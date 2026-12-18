using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Alerts;
using ThreatInventory.Core.Configuration;
using ThreatInventory.Core.Control;
using ThreatInventory.Core.Intelligence;
using ThreatInventory.Core.Secrets;
using ThreatInventory.Core.State;

namespace ThreatInventory.Core;

public static class ServiceCollectionExtensions
{
    public static IServiceCollection AddThreatInventoryCore(this IServiceCollection services, IConfiguration configuration)
    {
        var section = configuration.GetSection(ThreatInventoryOptions.SectionName);
        services.AddOptions<ThreatInventoryOptions>()
            .Bind(section)
            .PostConfigure(options =>
            {
                var scanRootsSection = section.GetSection("Discovery:ScanRoots");
                var configuredRoots = scanRootsSection.Get<string[]>();
                if (configuredRoots is not null)
                    options.Discovery.ScanRoots = [.. configuredRoots];
                else if (scanRootsSection.Value is { } scalarRoot)
                    options.Discovery.ScanRoots = string.IsNullOrWhiteSpace(scalarRoot) ? [] : [scalarRoot];
            })
            .ValidateOnStart();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<
            IValidateOptions<ThreatInventoryOptions>, ThreatInventoryOptionsValidator>());

        services.TryAddSingleton<IFilePermissionEnforcer>(provider =>
            new FilePermissionEnforcer(GetOptions(provider).ServiceAccount));
        services.TryAddSingleton<ISecretsProtector>(_ =>
        {
            if (OperatingSystem.IsWindows())
                return new DpapiSecretsProtector();
            if (OperatingSystem.IsLinux())
                return new LinuxSecretsProtector();
            throw new PlatformNotSupportedException("Secrets are supported on Windows and Linux.");
        });
        services.TryAddSingleton<IStateStore>(provider =>
        {
            var options = GetOptions(provider);
            return new JsonStateStore(options.ResolvedStatePath,
                provider.GetRequiredService<IFilePermissionEnforcer>());
        });
        services.TryAddSingleton<ISecretsStore>(provider =>
        {
            var options = GetOptions(provider);
            return new FileSecretsStore(options.ResolvedSecretsPath,
                provider.GetRequiredService<ISecretsProtector>(),
                provider.GetRequiredService<IFilePermissionEnforcer>());
        });
        services.TryAddSingleton<TimeProvider>(TimeProvider.System);
        services.TryAddSingleton<ScanProgressTracker>();
        services.TryAddSingleton<DiscoveryCoordinator>();
        services.TryAddSingleton<InventoryWorker>();
        services.TryAddSingleton<ControlCommandHandler>();

        services.TryAddSingleton<IEmailNotifier, MailKitEmailNotifier>();
        services.TryAddSingleton<ActionEmailAlerts>();

        return services.AddThreatInventoryIntelligence();
    }

    private static ThreatInventoryOptions GetOptions(IServiceProvider provider) =>
        provider.GetRequiredService<IOptions<ThreatInventoryOptions>>().Value;
}
