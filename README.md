# ThreatInventory

ThreatInventory is a C# worker service targeting .NET 10 LTS. It discovers installed
software and portable binaries on Windows and stores inventory locally.

## Layout

- `src/ThreatInventory.Core`: inventory and findings models, service contracts,
  configuration, and local state and secrets storage.
- `src/ThreatInventory.Platform.Windows`: registry, MSIX/Store, and winget discovery,
  bounded PE version scanning, and Windows installation notifications.
- `src/ThreatInventory.Worker`: executable host and service lifetime configuration.
  The same host supports the Windows Service Control Manager and Linux systemd
  when launched by them, or runs in the console for development.
- `tests/ThreatInventory.UnitTests`: xUnit tests of worker lifecycle and core behavior.
- `tests/ThreatInventory.IntegrationTests`: xUnit tests with
  [Testcontainers for .NET](https://dotnet.testcontainers.org/). Tests use nginx
  for an HTTP smoke test and Mailpit for SMTP delivery; neither is an application
  dependency.
- `tests/ThreatInventory.E2ETests`: xUnit smoke test that launches the built
  worker as a separate process and verifies startup. It runs without Docker
  because the worker has no external dependencies yet.

## Core configuration and storage

The `ThreatInventory` configuration section supports `Discovery:ScanRoots`
(recursive directories; defaults to the system drive on Windows or `/` on Linux),
`Schedule:IntelInterval` (defaults to two hours), and settings for SMTP, loopback
MCP, and local control. Windows discovery runs at startup and on
`Schedule:FullDiscoveryInterval` (default: one day). Registry, Windows Event Log,
and filesystem changes trigger debounced, incremental discovery between full scans.
If filesystem notifications overflow, the worker rescans the configured roots.
Linux discovery, vulnerability checks, and endpoints are not yet implemented.

On Windows, set `Discovery:ScanRoots` to a list of fully qualified directories,
including roots on different drives if needed. The system Windows directory is
excluded, and you can add `Discovery:ExcludePaths` and `Discovery:ExcludeGlobs`.
Scans run concurrently across volumes, bounded by `Discovery:MaxConcurrencyPerDisk`
and `Discovery:MaxPeHeaderReadBytes`; reparse points are skipped by default.
Discovery uses the service identity's read permissions and does not elevate itself.
`HKCU` is the service identity's hive. MSIX discovery requires access to the
all-users inventory; a denied query is not treated as an uninstall. Winget is optional.
PE metadata and embedded signer names are inventory hints,
not signature validation. Unavailable sources retain their previous evidence until
a successful scan can confirm a removal.

State and secrets default to `state.json` and `secrets.dat` under the service
account's local application data directory, in the `ThreatInventory` subdirectory.
Use `DataDirectory`, `StatePath`, or `SecretsPath` to override those locations.
Use dedicated, trusted directories: the stores restrict permissions on the
files and their containing directories. Configure `ServiceAccount` when a
dedicated Windows identity needs access. Windows secrets use machine-scoped
DPAPI and restricted NTFS ACLs; Linux secrets rely on service-owned 0600 files
in 0700 directories. Both stores verify staged writes before replacing the
live file and retain the previous file as a restricted `.bak` backup.
On Linux, an optional systemd `LoadCredential=secrets.json:…`
supplies the same versioned secrets JSON as a read-only override. Rotate it
at the credential source rather than through the store.

## Action-only SMTP alerts

Configure the `ThreatInventory:Smtp` section to enable alerts. With no `Host`,
SMTP is disabled.

```json
{
  "ThreatInventory": {
    "Smtp": {
      "Host": "smtp.example.net",
      "Port": 587,
      "UseTls": true,
      "From": "alerts@example.net",
      "To": ["admin@example.net"],
      "Username": "threatinventory",
      "MinimumVulnerabilitySeverity": "High"
    }
  }
}
```

TLS is mandatory: port 465 uses implicit TLS; other ports require STARTTLS.
Omit `Username` for a relay that does not require authentication.

For an authenticated relay, provision `SmtpPassword` in the secrets store;
do not put it in application settings or pass it on the command line. In an
admin provisioning utility, resolve `ISecretsStore` using the service's storage
configuration. Load the current secrets and save a new `ThreatInventorySecrets`
with the new `SmtpPassword` and the existing `McpBearerToken`. The store handles
DPAPI on Windows and file permissions on Linux. If using systemd
`LoadCredential`, instead set `smtpPassword` in the versioned secrets JSON at
the credential source and restart the service.

Alerts cover new or escalated vulnerabilities at or above
`Smtp:MinimumVulnerabilitySeverity` (default `High`), known exploited
vulnerabilities regardless of severity, expired software support, and overdue
updates flagged for manual intervention. No all-clear, no-change, or routine
digest emails are sent. The message includes only the actionable products,
versions and finding categories. Receipts in `state.json` deduplicate
successful sends by finding ID across restarts. Newly reported exploitation
or a qualifying severity escalation can trigger another alert. Each attempt
is capped at 25 findings, with at least five minutes between attempts. A failed
send is eligible on a later pass. A crash or state write failure between SMTP
acceptance and recording the receipt can cause a resend.

The intelligence scheduler should call `ActionEmailAlerts.ProcessAsync`
after committing each evaluation. Update individual sections of local state
through `IStateStore.UpdateAsync` to preserve receipts and concurrent changes.

## Build and test locally

Install the .NET 10 SDK. For integration tests, run a Docker-compatible engine
in Linux container mode (for example, Docker Desktop with Linux containers on
Windows).

```sh
dotnet build ThreatInventory.sln --configuration Release
dotnet test tests/ThreatInventory.UnitTests --configuration Release --no-build
dotnet test tests/ThreatInventory.IntegrationTests --configuration Release --no-build
dotnet test tests/ThreatInventory.E2ETests --configuration Release --no-build
```

To run only the authenticated STARTTLS and deduplication test against a disposable
Mailpit container:

```sh
dotnet test tests/ThreatInventory.IntegrationTests --configuration Release --filter FullyQualifiedName~SmtpAlertTests
```

GitHub Actions builds and runs unit tests on Windows and Ubuntu for pull
requests and pushes to `main`. Integration tests run on Ubuntu because the
GitHub-hosted Windows runners do not support Linux containers. End-to-end tests
run in a separate Ubuntu job. Each job uploads its TRX test results.
