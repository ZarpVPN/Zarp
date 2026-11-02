using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Zarp.Core;

static partial class Program
{
    static async Task TestFirstWorkingConnectAsync()
    {
        var strategies = new[] { PlainStrategy("first"), PlainStrategy("second"), PlainStrategy("third"), PlainStrategy("fourth") };
        var mock = new MockWarp(strategies);
        mock.Engine.Config.StopAfterWorking = 3;
        await mock.Engine.ConnectAsync();
        Check(mock.Engine.State == EngineState.Connected && mock.Engine.Selected.Id == "first" &&
            mock.Engine.Config.Results.Count == 1 && mock.Engine.Config.Results["first"].Confirmed,
            "The power button uses the first twice-checked strategy, independent of the quick scan quota");
        Check(mock.Calls.Last(c => c.StartsWith("tunnel endpoint")) == "tunnel endpoint reset",
            "The first connection restores automatic endpoint selection before connecting");

        mock = new MockWarp(strategies);
        await mock.Engine.SearchAsync(false);
        Check(mock.Engine.State == EngineState.Connected && mock.Engine.Config.Results.Count == 3 &&
            mock.Engine.Config.Results.Values.All(r => r.Confirmed), "Quick scan still finds three confirmed strategies");

        mock = new MockWarp(strategies);
        int applications = 0;
        mock.Traffic(samples => samples == 1 && ++applications == 1 ? -1 : 20);
        await mock.Engine.ConnectAsync();
        Check(mock.Engine.State == EngineState.Connected && mock.Engine.Selected.Id == "second" &&
            !mock.Engine.Config.Results["first"].Ok && !mock.Engine.Config.Results.ContainsKey("third"),
            "If applying the first confirmed strategy fails, the power button continues to the next usable strategy");

        mock = new MockWarp(strategies);
        var replies = new Queue<int>(new[] { 10, 10, -1, -1, 20, 20, 20 });
        mock.Traffic(samples => replies.Dequeue());
        await mock.Engine.ConnectAsync();
        Check(mock.Engine.State == EngineState.Connected && mock.Engine.Selected.Id == "third" &&
            !mock.Engine.Config.Results["second"].Ok && !mock.Engine.Config.Results.ContainsKey("fourth"),
            "An application failure followed by a failed test does not exhaust the first-working search quota");

        mock = new MockWarp(strategies);
        mock.Engine.Config.CustomEndpoints = "162.159.198.1:443\n162.159.198.2:443";
        await mock.Engine.ConnectAsync();
        Check(mock.Engine.State == EngineState.Connected && mock.Calls.Last(c => c.StartsWith("tunnel endpoint")).StartsWith("tunnel endpoint set "),
            "Cleanup must not unpin a custom endpoint after the first working connection");
    }

    static async Task TestScanResultVisibilityAsync()
    {
        Strategy first = PlainStrategy("failed-first"), second = PlainStrategy("failed-recheck"), untouched = PlainStrategy("untouched");
        var mock = new MockWarp(first, second, untouched);
        var engine = mock.Engine;
        SetPrivate(engine, "FindForeignVpns", (Func<List<string>>)(() => new List<string> { "Happ" }));
        engine.AskContinueWithVpn = (names, search) => true;
        var saved = new TestResult { StrategyId = second.Id, Ok = true, Confirmed = true, ConnectMs = 100, PingMs = 20 };
        engine.Config.Results[second.Id] = saved;
        var replies = new Queue<int>(new[] { -1, 20, -1 });
        mock.Traffic(samples => replies.Dequeue());
        await engine.TestStrategiesAsync(new[] { first, second });
        Check(engine.ResultFor(first.Id) != null && !engine.ResultFor(first.Id).Ok &&
            engine.ResultFor(second.Id).Rechecked && !engine.ResultFor(second.Id).Ok && engine.ResultFor(untouched.Id) == null,
            "Both a first-pass failure and a failed recheck are visible; only untouched strategies remain not tested");
        Check(ReferenceEquals(saved, engine.Config.Results[second.Id]) && !engine.Config.Results.ContainsKey(first.Id),
            "Testing through another VPN preserves trusted saved results");
        var disk = AppConfig.Load(Path.Combine(engine.DataDir, "zarp.json"));
        Check(disk.Results[second.Id].Confirmed && !disk.Results.ContainsKey(first.Id), "Provisional VPN failures do not replace trusted results on disk");
        using (var settings = NewForm("SettingsForm", engine))
        {
            var list = (ListView)settings.GetType().GetField("_list", PrivateInstance).GetValue(settings);
            Check(list.Items.Cast<ListViewItem>().Where(i => ((Strategy)i.Tag).Id != untouched.Id)
                .All(i => i.SubItems[3].Text != L.T("result.notTested") && i.SubItems[3].Text.Length > 0),
                "The settings table displays the actual failure even when the saved result was preserved");
        }
        engine.ReloadStrategies();
        Check(engine.ResultFor(first.Id) == null, "Removing a strategy also removes its transient scan result");
    }

    static async Task TestProxyRecoveryAsync()
    {
        const string link = "vless://" + TestUuid + "@docs.example:8433?security=tls&type=xhttp&path=%2F";
        var engine = SubscriptionEngine(out var fake, new[] { link });
        await engine.ConnectAsync();
        var selected = engine.Selected;
        int started = fake.Started.Count, resolved = fake.Resolved.Count;
        var result = engine.Config.Results[selected.Id];
        fake.BridgeDied = true;
        await engine.MonitorAsync();
        Check(engine.State == EngineState.Unknown && !fake.IsRunning && !engine.Zapret.Running,
            "Losing the Xray bridge removes the unusable adapter and queues recovery");
        Check(engine.ProxyRecoveryDelayMs == 1, "Recovery is immediately available after detecting a lost process");
        fake.BridgeDied = false;
        SetPrivate(engine, "_proxyRetryAt", DateTime.MinValue);
        fake.Resolve = host => "203.0.113.10";
        await engine.MonitorAsync();
        Check(engine.State == EngineState.Connected && fake.IsRunning && engine.Zapret.Running &&
            fake.Started.Count == started + 1 && fake.Started.Last().Tun && fake.Resolved.Count == resolved + 1 && fake.Started.Last().Address == "203.0.113.10",
            "Recovery starts the saved tunnel once, resolving the address again without a preliminary proxy or rescan");
        Check(engine.Selected.Id == selected.Id && ReferenceEquals(result, engine.Config.Results[selected.Id]),
            "Recovery preserves the selected strategy and its confirmed result");

        fake.Measure = s => new ProxyMeasure();
        await engine.MonitorAsync();
        await engine.MonitorAsync();
        Check(!fake.IsRunning && !engine.Zapret.Running && GetPrivate<Strategy>(engine, "_proxyRecoveryStrategy") != null,
            "Two consecutive traffic failures restart a stale tunnel even when its processes are alive");
        fake.Measure = s => new ProxyMeasure { Ok = true, FirstMs = 10, PingMs = 10 };
        SetPrivate(engine, "_proxyRetryAt", DateTime.MinValue);
        await engine.MonitorAsync();
        Check(engine.State == EngineState.Connected, "The stale tunnel is replaced with a working connection");

        // Потеря процесса после неудачной проверки трафика тоже должна восстанавливаться.
        fake.Measure = s => new ProxyMeasure();
        await engine.MonitorAsync();
        fake.IsRunning = false;
        await engine.MonitorAsync();
        Check(GetPrivate<Strategy>(engine, "_proxyRecoveryStrategy") != null, "A process lost while the state is Unknown still queues recovery");
        fake.Measure = s => new ProxyMeasure { Ok = true, FirstMs = 10, PingMs = 10 };
        SetPrivate(engine, "_proxyRetryAt", DateTime.MinValue);
        await engine.MonitorAsync();
        Check(engine.State == EngineState.Connected, "The connection recovers from Unknown");

        fake.IsRunning = false;
        await engine.MonitorAsync();
        fake.StartResult = s => new Msg("err.singboxTimeout");
        for (int attempt = 1; attempt <= 3; attempt++)
        {
            SetPrivate(engine, "_proxyRetryAt", DateTime.MinValue);
            await engine.MonitorAsync();
            Check(engine.State == EngineState.Unknown && !fake.IsRunning && !engine.Zapret.Running,
                "A failed recovery cleans up both programs and remains unverified");
        }
        started = fake.Started.Count;
        SetPrivate(engine, "_proxyRetryAt", DateTime.MinValue);
        await engine.MonitorAsync();
        Check(fake.Started.Count == started, "Recovery stops after three failed attempts");
        await engine.DisconnectAsync();
        fake.StartResult = s => null;
        await engine.MonitorAsync();
        Check(engine.State == EngineState.Idle && fake.Started.Count == started && !fake.IsRunning,
            "Explicit disconnection cancels pending recovery");
    }

    static async Task TestProxyRecoveryCancellationAsync()
    {
        foreach (bool cancelButton in new[] { false, true })
        {
            var engine = ProxyEngine(out var fake);
            await engine.ConnectAsync();
            fake.IsRunning = false;
            await engine.MonitorAsync();
            SetPrivate(engine, "_proxyRetryAt", DateTime.MinValue);
            var entered = new TaskCompletionSource<bool>();
            fake.MeasureTask = async (session, ct) =>
            {
                entered.TrySetResult(true);
                await Task.Delay(Timeout.Infinite, ct);
                return new ProxyMeasure();
            };
            var recovering = engine.MonitorAsync();
            await entered.Task;
            Check(engine.IsBusy, "An in-progress recovery is shown as connecting");
            await engine.MonitorAsync(checkTraffic: false, processExited: true);
            Check(!recovering.IsCompleted && engine.IsBusy, "A duplicate exit notification cannot cancel recovery already in progress");
            if (cancelButton) engine.Cancel();
            else await engine.DisconnectAsync();
            await recovering;
            int started = fake.Started.Count;
            await engine.MonitorAsync();
            Check(engine.State == EngineState.Idle && !fake.IsRunning && !engine.Zapret.Running && fake.Started.Count == started,
                "Both Cancel and Disconnect interrupt recovery, remove partial processes and prevent a later restart");
        }
    }

    static void TestProcessExitRecovery()
    {
        var engine = ProxyEngine(out var fake);
        Wait(engine.ConnectAsync);
        using (var main = NewForm("MainForm", engine, false, false))
        {
            PositionOffscreen(main);
            var handle = main.Handle; // сообщения событий обрабатываются без показа и активации окна
            var timer = GetPrivate<System.Windows.Forms.Timer>(main, "_monitor");
            timer.Stop();
            Check(timer.Interval == 15000 && !timer.Enabled, "The periodic timer is only for traffic checks and is stopped in this test");
            int started = fake.Started.Count, tunnelChecks = fake.TunnelChecks;
            int measures = fake.Measures;
            fake.IsRunning = false;
            fake.ExitNotification();
            PumpUntil(() => engine.State == EngineState.Connected && fake.Started.Count > started);
            Check(engine.State == EngineState.Connected && fake.Started.Count == started + 1 && fake.Started.Last().Tun,
                "An exit notification immediately recovers the saved connection without a timer tick");
            Check(fake.TunnelChecks == tunnelChecks + 1 && fake.Measures == measures + 1,
                "Event-driven recovery still verifies adapter routes and authenticated server traffic");

            started = fake.Started.Count;
            int attempts = 0;
            fake.StartResult = s => ++attempts == 1 ? new Msg("err.singboxTimeout") : null;
            fake.IsRunning = false;
            fake.ExitNotification();
            PumpUntil(() => engine.State == EngineState.Connected && fake.Started.Count == started + 2);
            Check(engine.State == EngineState.Connected && attempts == 2 && !timer.Enabled,
                "A failed event-triggered attempt schedules a single retry without the periodic timer");

            var staleNotification = fake.ExitNotification;
            Wait(engine.DisconnectAsync);
            started = fake.Started.Count;
            staleNotification();
            Application.DoEvents();
            Check(fake.ExitNotification == null && engine.State == EngineState.Idle && fake.Started.Count == started,
                "A late exit notification after explicit disconnect cannot reconnect");
        }
    }

    static async Task TestProcessExitDuringTrafficCheckAsync()
    {
        var engine = ProxyEngine(out var fake);
        await engine.ConnectAsync();
        var entered = new TaskCompletionSource<bool>();
        fake.MeasureTask = async (session, ct) =>
        {
            entered.TrySetResult(true);
            await Task.Delay(Timeout.Infinite, ct);
            return new ProxyMeasure();
        };
        var checking = engine.MonitorAsync();
        await entered.Task;
        fake.IsRunning = false;
        fake.MeasureTask = null;
        await engine.MonitorAsync(checkTraffic: false, processExited: true);
        await checking;
        Check(engine.State == EngineState.Connected && fake.IsRunning && engine.Zapret.Running,
            "An exit interrupts a stalled background traffic check and recovers immediately");
        await engine.DisconnectAsync();
    }

    static async Task TestProxyRecoveryDeadlineAsync()
    {
        var engine = ProxyEngine(out var fake);
        await engine.ConnectAsync();
        fake.IsRunning = false;
        await engine.MonitorAsync();
        SetPrivate(engine, "_proxyRetryAt", DateTime.MinValue);
        SetPrivate(engine, "ProxyRecoveryTimeoutMs", 1000);
        fake.MeasureTask = async (session, ct) =>
        {
            await Task.Delay(Timeout.Infinite, ct);
            return new ProxyMeasure();
        };
        await engine.MonitorAsync(checkTraffic: false);
        Check(engine.State == EngineState.Unknown && !fake.IsRunning && !engine.Zapret.Running &&
            GetPrivate<Strategy>(engine, "_proxyRecoveryStrategy") != null && GetPrivate<int>(engine, "_proxyRecoveryAttempts") == 1,
            "An attempt timeout removes the partial tunnel and schedules another attempt instead of cancelling recovery");
        fake.MeasureTask = null;
        SetPrivate(engine, "ProxyRecoveryTimeoutMs", 15000);
        SetPrivate(engine, "_proxyRetryAt", DateTime.MinValue);
        await engine.MonitorAsync(checkTraffic: false);
        Check(engine.State == EngineState.Connected, "The next attempt can succeed after a timed-out attempt");
        await engine.DisconnectAsync();
    }

    static void TestLanOverlayWarning()
    {
        var method = typeof(NetCheck).GetMethod("ShouldWarnAboutVpn", PrivateStatic);
        bool Warn(string name, string description, Func<IPAddress, int?> lookup) =>
            (bool)method.Invoke(null, new object[] { name, description, 40, 41, lookup });
        foreach (var name in new[] { "Radmin VPN", "ZeroTier", "Tailscale" })
        {
            Check(!Warn(name, "", ip => 12), "A LAN-only overlay does not intercept internet traffic: " + name);
            Check(!Warn(name, "", ip => null), "An unknown route alone does not make a LAN overlay an internet VPN: " + name);
            Check(Warn(name, "", ip => 40), "An overlay that really routes internet traffic is still detected: " + name);
        }
        Check(!Warn("Ethernet 2", "Famatech Radmin VPN Ethernet Adapter", ip => null), "Renaming Radmin does not restore the false warning");
        Check(Warn("Happ", "sing-tun", ip => null), "A regular VPN retains the conservative warning when route lookup is unavailable");
    }
}
