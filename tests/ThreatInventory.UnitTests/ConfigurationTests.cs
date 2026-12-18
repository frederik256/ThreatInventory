using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using ThreatInventory.Core;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Configuration;
using ThreatInventory.Core.Secrets;
using ThreatInventory.Core.State;
using Xunit;

namespace ThreatInventory.UnitTests;

public sealed class ConfigurationTests
{
    [Fact]
    public void DefaultsAreValidAndSecurityConscious()
    {
        var options = new ThreatInventoryOptions();

        Assert.Equal(OperatingSystem.IsWindows() ? Path.GetPathRoot(Environment.SystemDirectory) : "/",
            Assert.Single(options.Discovery.ScanRoots));
        Assert.True(options.Discovery.SkipReparsePoints);
        Assert.Equal(4, options.Discovery.MaxConcurrencyPerDisk);
        Assert.Equal(TimeSpan.FromHours(2), options.Schedule.IntelInterval);
        Assert.Equal("127.0.0.1", options.Mcp.ListenAddress);
        Assert.False(options.Mcp.EnableNetBirdOverlay);
        Assert.True(options.Smtp.UseTls);
        Assert.True(new ThreatInventoryOptionsValidator().Validate(null, options).Succeeded);
        Assert.Null(typeof(SmtpOptions).GetProperty("Password"));
        Assert.Null(typeof(McpOptions).GetProperty("BearerToken"));
    }

    [Fact]
    public void SmtpRequiresTlsAndRejectsHeaderInjection()
    {
        var options = new ThreatInventoryOptions
        {
            Smtp = new()
            {
                Host = "relay.example",
                From = "alerts@example.net",
                To = ["Administrator <admin@example.net>"]
            }
        };
        var validator = new ThreatInventoryOptionsValidator();
        Assert.True(validator.Validate(null, options).Succeeded);

        options.Smtp.UseTls = false;
        options.Smtp.To = ["admin@example.net\r\nBcc: intruder@example.net"];
        var result = validator.Validate(null, options);
        Assert.True(result.Failed);
        Assert.Contains("Smtp.UseTls must be true when SMTP is configured.", result.Failures!);
        Assert.Contains("SMTP requires a valid From mailbox and 1 to 25 valid To mailboxes.", result.Failures!);
    }

    [Fact]
    public void WingetCatalogRequiresHttpsWithoutUserInfoOrFragment()
    {
        var options = new ThreatInventoryOptions();
        var validator = new ThreatInventoryOptionsValidator();
        foreach (var invalid in new[] { "http://127.0.0.1/source.msix", "https://user@host/source.msix",
                     "https://host/source.msix#fragment" })
        {
            options.Intelligence.WingetCatalogUrl = invalid;
            Assert.Contains("Intelligence.WingetCatalogUrl must use HTTPS without credentials or a fragment.",
                validator.Validate(null, options).Failures!);
        }
    }

    [Fact]
    public void DefaultDataDirectoryIsFullyQualified()
    {
        var options = new ThreatInventoryOptions();

        Assert.True(Path.IsPathFullyQualified(options.DataDirectory));
    }

    [Theory]
    [InlineData("localhost", true)]
    [InlineData("::1", true)]
    [InlineData("127.0.0.2", true)]
    [InlineData("0.0.0.0", false)]
    [InlineData("192.0.2.1", false)]
    [InlineData("100.64.0.1", false)]
    [InlineData("localhost.example", false)]
    public void AllowsOnlyLoopbackMcpListeners(string address, bool valid)
    {
        var options = new ThreatInventoryOptions { Mcp = new() { ListenAddress = address } };

        Assert.Equal(valid, new ThreatInventoryOptionsValidator().Validate(null, options).Succeeded);
    }

    [Theory]
    [InlineData("localhost")]
    [InlineData("127.0.0.1")]
    [InlineData("::")]
    [InlineData("0.0.0.0")]
    [InlineData("192.0.2.1")]
    public void OverlayModeRejectsAddressesOutsideTheOverlay(string address)
    {
        var options = new ThreatInventoryOptions { Mcp = new() { ListenAddress = address, EnableNetBirdOverlay = true } };

        Assert.True(new ThreatInventoryOptionsValidator().Validate(null, options).Failed);
    }

    [Theory]
    [InlineData("100.64.0.0")]
    [InlineData("100.127.255.255")]
    public void OverlayConfigurationAcceptsAddressesInTheOverlayRange(string address)
    {
        var options = new ThreatInventoryOptions
        {
            Mcp = new() { ListenAddress = address, EnableNetBirdOverlay = true }
        };

        Assert.True(new ThreatInventoryOptionsValidator().Validate(null, options).Succeeded);
    }

    [Fact]
    public void ReportsEmptyRootsAndUnsafeLimits()
    {
        var options = new ThreatInventoryOptions
        {
            Discovery = new() { ScanRoots = [], MaxConcurrencyPerDisk = 0, MaxPeHeaderReadBytes = -1 },
            Schedule = new() { IntelInterval = TimeSpan.Zero },
            Mcp = new() { Port = 0, MaxRequestBodyBytes = -1, MaxConcurrentConnections = 0 }
        };

        var result = new ThreatInventoryOptionsValidator().Validate(null, options);

        Assert.True(result.Failed);
        Assert.Equal(5, result.Failures!.Count());
    }

    [Fact]
    public void RejectsCollidingStoragePathsAfterResolvingDefaultsAndDotSegments()
    {
        var options = new ThreatInventoryOptions { DataDirectory = Path.GetTempPath() };
        options.SecretsPath = Path.Combine(options.DataDirectory, "subdirectory", "..", "state.json");
        var validator = new ThreatInventoryOptionsValidator();

        Assert.Contains("StatePath and SecretsPath must resolve to different files.",
            validator.Validate(null, options).Failures!);

        options.SecretsPath = Path.Combine(options.DataDirectory, "STATE.JSON");

        Assert.Equal(!OperatingSystem.IsWindows(), validator.Validate(null, options).Succeeded);
    }

    [Fact]
    public void RejectsStoragePathCollisionsWithTheOtherStoresBackup()
    {
        var options = new ThreatInventoryOptions { DataDirectory = Path.GetTempPath() };
        var validator = new ThreatInventoryOptionsValidator();
        options.SecretsPath = Path.Combine(options.DataDirectory, "state.json.bak");

        Assert.Contains("StatePath and SecretsPath must not use each other's backup path.",
            validator.Validate(null, options).Failures!);

        options.SecretsPath = null;
        options.StatePath = Path.Combine(options.DataDirectory, "secrets.dat.bak");

        Assert.Contains("StatePath and SecretsPath must not use each other's backup path.",
            validator.Validate(null, options).Failures!);
    }

    [Fact]
    public void ScalarScanRootReplacesDefault()
    {
        var root = Path.Combine(Path.GetTempPath(), "one");
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["ThreatInventory:Discovery:ScanRoots"] = root
        }).Build();
        using var provider = new ServiceCollection().AddThreatInventoryCore(configuration).BuildServiceProvider();

        Assert.Equal(root, Assert.Single(provider.GetRequiredService<IOptions<ThreatInventoryOptions>>().Value.Discovery.ScanRoots));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("relative")]
    public void InvalidScalarScanRootFailsValidation(string root)
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["ThreatInventory:Discovery:ScanRoots"] = root
        }).Build();
        using var provider = new ServiceCollection().AddThreatInventoryCore(configuration).BuildServiceProvider();
        var options = provider.GetRequiredService<IOptions<ThreatInventoryOptions>>();

        var error = Assert.Throws<OptionsValidationException>(() => options.Value);
        Assert.Contains("Discovery.ScanRoots must contain fully qualified directory paths.", error.Failures);
    }

    [Fact]
    public void ConfiguredRootsReplaceDefaultsAndStoresResolveFromDi()
    {
        var roots = new[] { Path.Combine(Path.GetTempPath(), "one"), Path.Combine(Path.GetTempPath(), "two") };
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["ThreatInventory:Discovery:ScanRoots:0"] = roots[0],
            ["ThreatInventory:Discovery:ScanRoots:1"] = roots[1]
        }).Build();
        using var provider = new ServiceCollection().AddThreatInventoryCore(configuration).BuildServiceProvider();

        Assert.Equal(roots, provider.GetRequiredService<IOptions<ThreatInventoryOptions>>().Value.Discovery.ScanRoots);
        Assert.IsType<JsonStateStore>(provider.GetRequiredService<IStateStore>());
        Assert.IsType<FileSecretsStore>(provider.GetRequiredService<ISecretsStore>());
        Assert.Same(provider.GetRequiredService<IStateStore>(), provider.GetRequiredService<IStateStore>());
    }
}
