using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using DotNet.Testcontainers.Builders;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using ThreatInventory.Core;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Alerts;
using ThreatInventory.Core.Models;
using Xunit;

namespace ThreatInventory.IntegrationTests;

public sealed class SmtpAlertTests
{
    [Fact]
    public async Task SendsOnlyActionableEmailViaAuthenticatedStartTlsAndDeduplicatesAcrossRestart()
    {
        var now = DateTimeOffset.UtcNow;
        using var serverKey = RSA.Create(2048);
        var serverRequest = new CertificateRequest("CN=localhost", serverKey, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("localhost");
        names.AddIpAddress(IPAddress.Loopback);
        serverRequest.CertificateExtensions.Add(names.Build());
        serverRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, true));
        using var server = serverRequest.CreateSelfSigned(now.AddHours(-1), now.AddHours(1));
        var trustLocation = OperatingSystem.IsWindows() ? StoreLocation.LocalMachine : StoreLocation.CurrentUser;
        using var trustStore = new X509Store(StoreName.Root, trustLocation);
        trustStore.Open(OpenFlags.ReadWrite);
        using var trustAnchor = X509CertificateLoader.LoadCertificate(server.RawData);
        trustStore.Add(trustAnchor);

        var directory = Path.Combine(Path.GetTempPath(), $"threatinventory-mailpit-{Guid.NewGuid():N}");
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));
            var password = Guid.NewGuid().ToString("N");
            await using var mailpit = new ContainerBuilder("axllent/mailpit:v1.30.0")
                .WithPortBinding(1025, assignRandomHostPort: true)
                .WithPortBinding(8025, assignRandomHostPort: true)
                .WithResourceMapping(Encoding.ASCII.GetBytes(server.ExportCertificatePem()), FilePath.Of("/cert.pem"))
                .WithResourceMapping(Encoding.ASCII.GetBytes(serverKey.ExportPkcs8PrivateKeyPem()), FilePath.Of("/key.pem"))
                .WithEnvironment("MP_SMTP_TLS_CERT", "/cert.pem")
                .WithEnvironment("MP_SMTP_TLS_KEY", "/key.pem")
                .WithEnvironment("MP_SMTP_REQUIRE_STARTTLS", "true")
                .WithEnvironment("MP_SMTP_AUTH", $"integration:{password}")
                .WithWaitStrategy(Wait.ForUnixContainer().UntilHttpRequestIsSucceeded(request => request.ForPort(8025)))
                .Build();

            await mailpit.StartAsync(timeout.Token);
            using var http = new HttpClient
            {
                BaseAddress = new UriBuilder("http", mailpit.Hostname, mailpit.GetMappedPublicPort(8025)).Uri
            };

            var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ThreatInventory:DataDirectory"] = directory,
                ["ThreatInventory:Smtp:Host"] = mailpit.Hostname,
                ["ThreatInventory:Smtp:Port"] = mailpit.GetMappedPublicPort(1025).ToString(),
                ["ThreatInventory:Smtp:Username"] = "integration",
                ["ThreatInventory:Smtp:From"] = "alerts@example.net",
                ["ThreatInventory:Smtp:To:0"] = "admin@example.net"
            }).Build();
            var services = new ServiceCollection().AddThreatInventoryCore(configuration);
            using (var provider = services.BuildServiceProvider())
            {
                await provider.GetRequiredService<ISecretsStore>().SaveAsync(new() { SmtpPassword = password },
                    timeout.Token);
                var alerts = provider.GetRequiredService<ActionEmailAlerts>();
                var state = provider.GetRequiredService<IStateStore>();
                await alerts.ProcessAsync(timeout.Token);
                Assert.Empty(await MessageIdsAsync());

                var app = new InstalledApp("private-app-id", "Example Editor", "1.0")
                {
                    InstallDirectory = "/home/private-user/editor",
                    Evidence = [new(DiscoverySource.Registry, "1.0") { Location = "HKLM/private-key" }]
                };
                await state.SaveAsync(new()
                {
                    Apps = [app, new("second", "Routine App", "2.0"), new("third", "Fake\r\nBcc: intruder@example.net", "3.0")],
                    Findings = [
                        new("private-finding-id", app.Id, FindingType.Vulnerability, FindingSeverity.High)
                            { RecommendedVersion = "1.1", AdvisoryUrl = new Uri("https://machine.local/private-advisory") },
                        new("routine", "second", FindingType.Outdated, FindingSeverity.Low),
                        new("injected", "third", FindingType.EndOfLife, FindingSeverity.Low)
                    ]
                }, timeout.Token);
                await alerts.ProcessAsync(timeout.Token);
            }

            using var restarted = services.BuildServiceProvider();
            await restarted.GetRequiredService<ActionEmailAlerts>().ProcessAsync(timeout.Token);

            var id = Assert.Single(await MessageIdsAsync());
            var message = await http.GetFromJsonAsync<JsonElement>($"api/v1/message/{id}", timeout.Token);
            Assert.Equal("ThreatInventory: Action required", message.GetProperty("Subject").GetString());
            Assert.Equal("admin@example.net",
                Assert.Single(message.GetProperty("To").EnumerateArray()).GetProperty("Address").GetString());
            var body = Assert.IsType<string>(message.GetProperty("Text").GetString());
            Assert.Contains("Example Editor (installed: 1.0; recommended: 1.1)", body);
            Assert.Contains("[redacted]", body);
            foreach (var privateValue in new[] { "Routine App", "private-user", "private-key", "private-app-id",
                         "private-finding-id", "machine.local", "intruder@example.net", password })
                Assert.DoesNotContain(privateValue, body);

            async Task<string[]> MessageIdsAsync()
            {
                var result = await http.GetFromJsonAsync<JsonElement>("api/v1/messages", timeout.Token);
                return result.GetProperty("messages").EnumerateArray()
                    .Select(message => message.GetProperty("ID").GetString()!).ToArray();
            }
        }
        finally
        {
            trustStore.Remove(trustAnchor);
            if (Directory.Exists(directory))
                Directory.Delete(directory, recursive: true);
        }
    }
}
