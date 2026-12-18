using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using ThreatInventory.Core;
using ThreatInventory.Core.Control;
using ThreatInventory.Platform.Windows;

await Host.CreateDefaultBuilder(args)
    .UseWindowsService(options => options.ServiceName = "ThreatInventory")
    .UseSystemd()
    .ConfigureServices((context, services) =>
    {
        services.AddThreatInventoryCore(context.Configuration)
            .AddHostedService(provider => provider.GetRequiredService<InventoryWorker>())
            .AddHostedService<ControlPipeServer>();
        if (OperatingSystem.IsWindows())
            services.AddThreatInventoryWindowsPlatform();
    })
    .Build()
    .RunAsync();
