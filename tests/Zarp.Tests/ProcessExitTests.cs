using System;
using System.Diagnostics;
using System.IO;
using System.Threading;
using Zarp.Core;

static partial class Program
{
    static void TestProcessExitNotifications()
    {
        string boxDir = Path.Combine(_data, "exit-events", "box"), bridgeDir = Path.Combine(_data, "exit-events", "bridge");
        Directory.CreateDirectory(boxDir);
        Directory.CreateDirectory(bridgeDir);
        var box = new SingBox(boxDir);
        var bridge = new Xray(bridgeDir);
        File.Copy(SleepingWinws(), box.Exe);
        File.Copy(SleepingWinws(), bridge.Exe);
        var runtime = new ProxyRuntime(box, bridge);
        SetPrivate(runtime, "_bridged", true);
        Process StartStub(string executable) => Process.Start(new ProcessStartInfo(executable) { UseShellExecute = false, CreateNoWindow = true });

        using (var signaled = new ManualResetEventSlim())
        {
            int notifications = 0;
            try
            {
                using (var boxProcess = StartStub(box.Exe))
                using (var bridgeProcess = StartStub(bridge.Exe))
                {
                    Check(runtime.Intact, "Both harmless stand-in processes are running before exit observation starts");
                    runtime.WatchForExit(() => { Interlocked.Increment(ref notifications); signaled.Set(); });
                    bridgeProcess.Kill();
                    Check(signaled.Wait(5000) && Volatile.Read(ref notifications) == 1 && !boxProcess.HasExited,
                        "The real Process.Exited event reports a lost Xray bridge without polling or stopping sing-box");
                    boxProcess.Kill();
                    boxProcess.WaitForExit(5000);
                    Check(Volatile.Read(ref notifications) == 1, "Losing both processes produces only one notification for the session");
                }
                runtime.Stop();

                notifications = 0;
                signaled.Reset();
                using (var boxProcess = StartStub(box.Exe))
                using (var bridgeProcess = StartStub(bridge.Exe))
                {
                    runtime.WatchForExit(() => { Interlocked.Increment(ref notifications); signaled.Set(); });
                    runtime.Stop();
                    Check(boxProcess.WaitForExit(5000) && bridgeProcess.WaitForExit(5000) && !signaled.Wait(100),
                        "A planned stop disarms exit observation before killing either program");
                }

                runtime.WatchForExit(() => Interlocked.Increment(ref notifications));
                Check(Volatile.Read(ref notifications) == 1, "A process that exited before observation was attached is reported once");
            }
            finally { runtime.Stop(); }
        }
    }
}
