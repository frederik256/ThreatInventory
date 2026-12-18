using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using ThreatInventory.Core;
using ThreatInventory.Platform.Windows;

await Host.CreateDefaultBuilder(args)
    .UseWindowsService(options => options.ServiceName = "ThreatInventory")
    .UseSystemd()
    .ConfigureServices((context, services) =>
    {
        services.AddThreatInventoryCore(context.Configuration).AddHostedService<InventoryWorker>();
        if (OperatingSystem.IsWindows())
            services.AddThreatInventoryWindowsPlatform();
    })
    .Build()
    .RunAsync();
