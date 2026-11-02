using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;

namespace Zarp.Core
{
    /// <summary>Одно уведомление о завершении любого процесса цепочки. Освобождение наблюдателя не останавливает процессы.</summary>
    internal sealed class ProcessExitWatcher : IDisposable
    {
        readonly object _sync = new object();
        readonly List<Process> _processes = new List<Process>();
        readonly Action _onExit;
        bool _disposed, _notified;

        public ProcessExitWatcher(IEnumerable<string> executables, Action onExit)
        {
            _onExit = onExit;
            foreach (string executable in executables)
            {
                bool found = false;
                foreach (var process in Process.GetProcessesByName(Path.GetFileNameWithoutExtension(executable)))
                {
                    if (!ProcessUtil.SamePath(ProcessUtil.GetProcessPath(process), executable))
                    {
                        process.Dispose();
                        continue;
                    }
                    found = true;
                    _processes.Add(process);
                    process.Exited += OnExited;
                    try
                    {
                        process.EnableRaisingEvents = true;
                        if (process.HasExited) Notify(); // процесс мог завершиться между поиском и подпиской
                    }
                    catch (InvalidOperationException) { Notify(); }
                    catch (System.ComponentModel.Win32Exception e) { Log.Write(L.T("log.error", e.Message)); }
                }
                if (!found) Notify();
            }
        }

        void OnExited(object sender, EventArgs e) => Notify();

        void Notify()
        {
            lock (_sync)
            {
                if (_disposed || _notified) return;
                _notified = true;
            }
            try { _onExit(); }
            catch (Exception e) { Log.Write(L.T("log.error", e.Message)); }
        }

        public void Dispose()
        {
            List<Process> processes;
            lock (_sync)
            {
                if (_disposed) return;
                _disposed = true;
                processes = _processes.ToList();
                _processes.Clear();
            }
            foreach (var process in processes)
            {
                process.Exited -= OnExited;
                process.Dispose();
            }
        }
    }
}
