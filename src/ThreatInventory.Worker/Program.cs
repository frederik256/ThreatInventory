using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using ThreatInventory.Core;
using ThreatInventory.Platform.Windows;
using ThreatInventory.Worker;

await Host.CreateDefaultBuilder(args)
    .UseWindowsService(options => options.ServiceName = "ThreatInventory")
    .UseSystemd()
    .ConfigureThreatInventoryMcp()
    .ConfigureServices((context, services) =>
    {
        services.AddThreatInventoryCore(context.Configuration);
        services.AddSingleton<InventoryWorker>();
        services.AddSingleton<IDiscoveryScanTrigger>(provider => provider.GetRequiredService<InventoryWorker>());
        services.AddHostedService(provider => provider.GetRequiredService<InventoryWorker>());
        if (OperatingSystem.IsWindows())
            services.AddThreatInventoryWindowsPlatform();
    })
    .Build()
    .RunAsync();
