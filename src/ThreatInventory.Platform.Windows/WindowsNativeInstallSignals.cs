using System.Diagnostics.Eventing.Reader;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Models;

namespace ThreatInventory.Platform.Windows;

[SupportedOSPlatform("windows")]
internal sealed class RegistryInstallSignals(ILogger<RegistryInstallSignals> logger) : IInstallSignalSource
{
    public IDisposable Subscribe(Action<InstallChange> publish, CancellationToken cancellationToken)
    {
        var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var tasks = (from hive in new[] { RegistryHive.LocalMachine, RegistryHive.CurrentUser }
                     from view in WindowsUninstallRegistry.Views
                     select Task.Factory.StartNew(() => Listen(hive, view, publish, stop.Token), CancellationToken.None,
                         TaskCreationOptions.LongRunning, TaskScheduler.Default)).ToArray();
        return new RegistrySubscriptions(stop, tasks);
    }

    private void Listen(RegistryHive hive, RegistryView view, Action<InstallChange> publish, CancellationToken token)
    {
        try
        {
            using var root = RegistryKey.OpenBaseKey(hive, view);
            using var changed = new AutoResetEvent(false);
            var handles = new WaitHandle[] { token.WaitHandle, changed };
            while (!token.IsCancellationRequested)
            {
                var path = WindowsUninstallRegistry.KeyPath;
                RegistryKey? key;
                while ((key = root.OpenSubKey(path)) is null && path.Contains('\\'))
                    path = path[..path.LastIndexOf('\\')];
                using (key)
                {
                    if (key is null)
                        return;
                    const uint NotifyName = 1, NotifyLastSet = 4, NotifyThreadAgnostic = 0x10000000;
                    var subtree = path == WindowsUninstallRegistry.KeyPath;
                    var result = RegNotifyChangeKeyValue(key.Handle, subtree,
                        NotifyThreadAgnostic | NotifyName | (subtree ? NotifyLastSet : 0), changed.SafeWaitHandle, true);
                    if (result != 0)
                    {
                        logger.LogDebug("Could not register an Uninstall registry notification ({ErrorCode}).", result);
                        if (token.WaitHandle.WaitOne(TimeSpan.FromSeconds(30)))
                            return;
                        continue;
                    }
                    if (WaitHandle.WaitAny(handles) == 0)
                        return;
                }
                publish(new InstallChange("", false) { Source = DiscoverySource.Registry });
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            logger.LogDebug("Could not watch Uninstall registry entries ({ErrorType}).", ex.GetType().Name);
        }
    }

    [DllImport("advapi32.dll")]
    private static extern int RegNotifyChangeKeyValue(SafeRegistryHandle key,
        [MarshalAs(UnmanagedType.Bool)] bool watchSubtree, uint filter, SafeWaitHandle signal,
        [MarshalAs(UnmanagedType.Bool)] bool asynchronous);

    private sealed class RegistrySubscriptions(CancellationTokenSource stop, Task[] tasks) : IDisposable
    {
        public void Dispose()
        {
            stop.Cancel();
            try { Task.WaitAll(tasks); }
            finally { stop.Dispose(); }
        }
    }
}

[SupportedOSPlatform("windows")]
internal sealed class EventLogInstallSignals(ILogger<EventLogInstallSignals> logger) : IInstallSignalSource
{
    public IDisposable Subscribe(Action<InstallChange> publish, CancellationToken cancellationToken)
    {
        var subscriptions = new InstallSignalSubscriptions();
        Add("Application", "*[System[Provider[@Name='MsiInstaller'] and " +
            "(EventID=1033 or EventID=1034 or EventID=1035 or EventID=11707 or EventID=11724)]]",
            DiscoverySource.Registry);
        Add("Microsoft-Windows-AppXDeploymentServer/Operational", "*[System[(Level=4)]]", DiscoverySource.Msix);
        return subscriptions;

        void Add(string channel, string query, DiscoverySource source)
        {
            EventLogWatcher? watcher = null;
            try
            {
                watcher = new EventLogWatcher(new EventLogQuery(channel, PathType.LogName, query));
                watcher.EventRecordWritten += (_, args) =>
                {
                    using var record = args.EventRecord;
                    if (record is not null)
                        publish(new InstallChange("", record.Id is 1034 or 11724 && source == DiscoverySource.Registry)
                        { Source = source });
                    else if (args.EventException is { } exception)
                        logger.LogDebug("An installation event subscription stopped ({ErrorType}).", exception.GetType().Name);
                };
                watcher.Enabled = true;
                subscriptions.Add(watcher);
            }
            catch (Exception ex) when (ex is EventLogException or UnauthorizedAccessException)
            {
                watcher?.Dispose();
                logger.LogDebug("Could not watch a Windows installation event log ({ErrorType}).", ex.GetType().Name);
            }
        }
    }
}
