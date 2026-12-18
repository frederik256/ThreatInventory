using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using ThreatInventory.Core;

await Host.CreateDefaultBuilder(args)
    .UseWindowsService(options => options.ServiceName = "ThreatInventory")
    .UseSystemd()
    .ConfigureServices((context, services) => services
        .AddThreatInventoryCore(context.Configuration)
        .AddHostedService<InventoryWorker>())
    .Build()
    .RunAsync();
