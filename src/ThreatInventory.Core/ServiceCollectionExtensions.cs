using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Configuration;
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
                var configuredRoots = section.GetSection("Discovery:ScanRoots").Get<string[]>();
                if (configuredRoots is not null)
                    options.Discovery.ScanRoots = [.. configuredRoots];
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
            return new JsonStateStore(options.StatePath ?? Path.Combine(options.DataDirectory, "state.json"),
                provider.GetRequiredService<IFilePermissionEnforcer>());
        });
        services.TryAddSingleton<ISecretsStore>(provider =>
        {
            var options = GetOptions(provider);
            return new FileSecretsStore(options.SecretsPath ?? Path.Combine(options.DataDirectory, "secrets.dat"),
                provider.GetRequiredService<ISecretsProtector>(),
                provider.GetRequiredService<IFilePermissionEnforcer>());
        });

        return services;
    }

    private static ThreatInventoryOptions GetOptions(IServiceProvider provider) =>
        provider.GetRequiredService<IOptions<ThreatInventoryOptions>>().Value;
}
