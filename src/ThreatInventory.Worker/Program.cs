using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using ThreatInventory.Core;

await Host.CreateDefaultBuilder(args)
    .UseWindowsService(options => options.ServiceName = "ThreatInventory")
    .UseSystemd()
    .ConfigureServices(services => services.AddHostedService<InventoryWorker>())
    .Build()
    .RunAsync();
