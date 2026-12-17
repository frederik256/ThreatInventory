using DotNet.Testcontainers.Builders;
using Xunit;

namespace ThreatInventory.IntegrationTests;

public sealed class ContainerDependencyTests
{
    [Fact]
    public async Task CanReachAnHttpDependency()
    {
        await using var dependency = new ContainerBuilder()
            .WithImage("nginx:1.28-alpine")
            .WithPortBinding(80, assignRandomHostPort: true)
            .WithWaitStrategy(Wait.ForUnixContainer()
                .UntilHttpRequestIsSucceeded(request => request.ForPort(80)))
            .Build();

        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        await dependency.StartAsync(timeout.Token);

        using var client = new HttpClient();
        var address = new UriBuilder("http", dependency.Hostname, dependency.GetMappedPublicPort(80));
        var response = await client.GetStringAsync(address.Uri, timeout.Token);

        Assert.Contains("Welcome to nginx!", response);
    }
}
