# ThreatInventory

ThreatInventory is a C# worker service targeting .NET 10 LTS. The repository starts
with a service and CI scaffold; it does not yet perform inventory scans.

## Layout

- `src/ThreatInventory.Core`: inventory and findings models, service contracts,
  configuration, and local state and secrets storage.
- `src/ThreatInventory.Worker`: executable host and service lifetime configuration.
  The same host supports the Windows Service Control Manager and Linux systemd
  when launched by them, or runs in the console for development.
- `tests/ThreatInventory.UnitTests`: xUnit tests of worker lifecycle and core behavior.
- `tests/ThreatInventory.IntegrationTests`: xUnit tests with
  [Testcontainers for .NET](https://dotnet.testcontainers.org/). The initial
  smoke test reaches an HTTP dependency in a disposable nginx container; nginx
  is not an application dependency.
- `tests/ThreatInventory.E2ETests`: xUnit smoke test that launches the built
  worker as a separate process and verifies startup. It runs without Docker
  because the worker has no external dependencies yet.

## Core configuration and storage

The `ThreatInventory` configuration section supports `Discovery:ScanRoots`
(recursive directories; defaults to the system drive on Windows or `/` on Linux),
`Schedule:IntelInterval` (defaults to two hours), and settings for SMTP, loopback
MCP, and local control. The worker does not yet scan or expose an endpoint.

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

Set `ThreatInventory:Smtp:Host`, `Port`, `From` and `To` to enable SMTP.
TLS is mandatory: port 465 uses implicit TLS; other ports require STARTTLS.
For authenticated relays, set `Username` in the SMTP settings and provision
`SmtpPassword` through the secrets store, not through configuration.

Alerts cover new or escalated vulnerabilities at or above
`Smtp:MinimumVulnerabilitySeverity` (default `High`), known exploited
vulnerabilities regardless of severity, expired software support, and overdue
updates flagged for manual intervention. No all-clear or routine messages are
sent. The message includes only the actionable products, versions and finding
categories. Successful sends are recorded in `state.json` by finding ID, and
each attempt is capped at 25 findings, with at least five minutes between
attempts. A failed send is eligible on a later pass. A crash or state write
failure between SMTP acceptance and recording the receipt can cause a resend.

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

GitHub Actions builds and runs unit tests on Windows and Ubuntu for pull
requests and pushes to `main`. Integration tests run on Ubuntu because the
GitHub-hosted Windows runners do not support Linux containers. End-to-end tests
run in a separate Ubuntu job. Each job uploads its TRX test results.
