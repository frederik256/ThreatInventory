using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using ThreatInventory.Core.Abstractions;

namespace ThreatInventory.Platform.Windows;

public static class ServiceCollectionExtensions
{
    public static IServiceCollection AddThreatInventoryWindowsPlatform(this IServiceCollection services)
    {
        if (!OperatingSystem.IsWindows())
            return services;

        services.TryAddSingleton<TimeProvider>(TimeProvider.System);
        services.TryAddSingleton<IUninstallRegistry, WindowsUninstallRegistry>();
        services.TryAddSingleton<IWindowsPackageCommands, WindowsPackageCommands>();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IInstalledAppCollector, WindowsRegistryAppCollector>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IInstalledAppCollector, WindowsMsixAppCollector>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IInstalledAppCollector, WindowsWingetAppCollector>());
        services.TryAddSingleton<IScanFileSystem, ScanFileSystem>();
        services.TryAddSingleton<IPeVersionInfoReader, PeVersionInfoReader>();
        services.TryAddSingleton<IFileSystemScanner, WindowsFileSystemScanner>();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IInstallSignalSource, RegistryInstallSignals>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IInstallSignalSource, EventLogInstallSignals>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IInstallSignalSource, FileSystemInstallSignals>());
        services.TryAddSingleton<IInstallWatcher>(provider => new WindowsInstallWatcher(
            provider.GetServices<IInstallSignalSource>(), provider.GetRequiredService<TimeProvider>(),
            TimeSpan.FromSeconds(2)));
        return services;
    }
}
