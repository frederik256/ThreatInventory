using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Configuration;

namespace ThreatInventory.Core.Intelligence;

internal static class IntelligenceServiceCollectionExtensions
{
    internal static IServiceCollection AddThreatInventoryIntelligence(this IServiceCollection services)
    {
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<FeedHttpClient>(provider => new FeedHttpClient(new HttpClient(new SocketsHttpHandler
        {
            AutomaticDecompression = DecompressionMethods.All,
            AllowAutoRedirect = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(15)
        }, disposeHandler: true), provider.GetRequiredService<IOptions<ThreatInventoryOptions>>(),
            provider.GetRequiredService<TimeProvider>()));
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IIntelligenceFeed, MozillaReleaseFeed>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IIntelligenceFeed, ChromeReleaseFeed>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IIntelligenceFeed, EndOfLifeFeed>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IIntelligenceFeed, OsvFeed>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IIntelligenceFeed, KevFeed>());
        services.TryAddSingleton<ProductCatalog>();
        services.TryAddSingleton<IntelligenceEngine>();
        services.TryAddSingleton<IntelligenceScheduler>();
        services.TryAddSingleton<IIntelligenceScanTrigger>(provider => provider.GetRequiredService<IntelligenceScheduler>());
        services.AddHostedService(provider => provider.GetRequiredService<IntelligenceScheduler>());
        return services;
    }
}
