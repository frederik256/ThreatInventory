# ThreatInventory

ThreatInventory is a C# worker service targeting .NET 10 LTS. It discovers installed
software and portable binaries on Windows, evaluates the local inventory for
vulnerabilities and end-of-life software, sends actionable SMTP alerts when configured,
and exposes actionable updates over MCP without exposing full inventory.

## Layout

- `src/ThreatInventory.Core`: inventory and findings models, service contracts,
  configuration, and local state and secrets storage.
- `src/ThreatInventory.Platform.Windows`: registry, MSIX/Store, and winget discovery,
  bounded PE version scanning, and Windows installation notifications.
- `src/ThreatInventory.Worker`: executable host and service lifetime configuration.
  The same host supports the Windows Service Control Manager and Linux systemd
  when launched by them, or runs in the console for development.
- `src/ThreatInventory.Cli`: the `threatinv` command-line client for local administrators.
- `tests/ThreatInventory.UnitTests`: xUnit tests of worker lifecycle and core behavior.
- `tests/ThreatInventory.IntegrationTests`: xUnit tests with
  [Testcontainers for .NET](https://dotnet.testcontainers.org/). Tests use nginx
  for an HTTP smoke test, WireMock for intelligence feeds, and Mailpit for SMTP
  delivery. MCP integration tests use real loopback Kestrel without containers.
- `tests/ThreatInventory.E2ETests`: xUnit tests that launch the built worker as a
  separate process and exercise both the CLI and MCP with the official C# client.

## Core configuration and storage

The `ThreatInventory` configuration section supports `Discovery:ScanRoots`
(recursive directories; defaults to the root of the Windows system directory's
drive, not all fixed drives, or `/` on Linux),
`Schedule:IntelInterval` (defaults to two hours), and settings for SMTP, loopback
MCP, and local control. Windows discovery runs at startup and on
`Schedule:FullDiscoveryInterval` (default: one day), or on demand with
`threatinv scan --target discovery`. Each scan compares the registry, MSIX, winget, and
filesystem-discovered application anchors with the previous manifest in `state.json` to
reconcile additions, changes, and removals. Inventory and manifest are saved
together atomically, so the next scan can detect changes made while the service
was stopped. The first scan establishes a baseline; a missing or invalid
manifest in an otherwise valid state file is rebuilt at the next scan.
Changes are detected at scan time, not by OS or filesystem notifications.
The intelligence scheduler evaluates the inventory already in local state. On a
fresh installation, discovery must populate inventory before intelligence can
evaluate it. Linux discovery is not yet implemented.

On Windows, set `Discovery:ScanRoots` to a list of fully qualified directories,
including roots on different drives if needed. The system Windows directory is
excluded, and you can add `Discovery:ExcludePaths` and `Discovery:ExcludeGlobs`.
Scans run concurrently across volumes, with up to four concurrent operations
per volume by default (`Discovery:MaxConcurrencyPerDisk`). Filesystem discovery
skips known application install folders reported by Registry, MSIX (Store), or
winget when an install location is available. In other folders it probes
top-level `.exe` files first, preferring one whose name matches the folder, then
falls back to other supported binaries (`.dll`, `.sys`, `.ocx`, `.scr`, `.cpl`,
`.drv`, and `.efi`, case-insensitive). The first binary with usable PE version
metadata identifies the application; the scanner uses the product name or
filename and stops scanning that folder and its subfolders. When no binary
identifies an app, the scanner continues into the subfolders. Configured scan
roots are not pruned when a top-level binary identifies an app.

The manifest records the single filesystem anchor's path, size, UTC modification
time, and MD5 hash if it is no larger than 64 KiB or the configured read cap,
whichever is smaller. Each scan checks the anchor again to detect updates or
removals; changes confined to other files in a pruned folder are not tracked.
`Discovery:MaxPeHeaderReadBytes` caps metadata reads. MD5 hashes are for change
detection only, not security verification, and older manifests remain readable.
Reparse points are skipped by default as the scanner traverses each directory.
Discovery uses the service identity's read permissions, skips unreadable paths,
and does not elevate itself. It does not implement Windows backup-mode reads;
granting `SeBackupPrivilege` is not supported or required.
`HKCU` is the service identity's hive. MSIX discovery requires access to the
all-users inventory; a denied query is not treated as an uninstall. Winget is
optional, and `winget list` does not currently report install locations.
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

## Local administration with `threatinv`

Build the solution, then run the `threatinv` executable from the CLI project's
output directory (`src/ThreatInventory.Cli/bin/Release/net10.0/`, with `.exe` on
Windows). Start the worker before using the CLI. Run `threatinv --help` or
`threatinv <command> --help` for options. Commands show tables by default;
add `--json` for scriptable output. Errors return a nonzero exit code.

| Command | What it does |
| --- | --- |
| `status [--watch]` | Show service health, application and finding counts, scan times, and live scan activity (phase, elapsed time, and items processed). Use `--watch` to refresh until Ctrl+C. |
| `inventory [--name TEXT] [--vendor TEXT] [--path TEXT]` | List installed software. Filters match substrings and can be combined. |
| `findings [--status active\|snoozed\|resolved\|all] [--severity low\|medium\|high\|critical] [--type cve\|eol\|outdated]` | List findings. Defaults to active findings. |
| `scan [--target discovery\|intel\|all] [--no-wait]` | Queue a scan and show per-phase progress until it finishes. Defaults to both; an active scan or cooldown can prevent queuing. Discovery is currently Windows-only. Use `--no-wait` to return as soon as the service accepts the request. |
| `snooze ID --reason TEXT --until EXPIRY` | Suppress a finding until a future ISO 8601 timestamp with an offset, or for a duration such as `7d`, `8h`, or `30m`. |
| `unsnooze ID` | Remove a finding's snooze. |
| `secret set [--smtp-password] [--mcp-bearer-token] [--from-stdin]` | Set or rotate the selected credentials, preserving ones you didn't select. |
| `config` | Show effective non-secret configuration, validation, and whether each credential is set. |

Progress counts are work units (for example, collectors or feeds), not elapsed-time
estimates. When idle, status shows the progress fields as unavailable. The
filesystem phase shows how many files have been processed, with an
indeterminate bar because the total is not known in advance. Ctrl+C stops watching
or waiting; it does not cancel work in the service. When stdout is redirected, watch prints snapshots instead of an
animated panel, and scan prints only the final result. `status --watch --json`
emits one JSON object per line; `scan --json` emits one result with the final
scan states. Use `scan --no-wait --json` for the immediate queue acknowledgment.

The control API is separate from MCP and does not listen on TCP. Full inventory
and filesystem paths are only available on the admin channel.
If the control endpoint cannot start, the worker logs the error and continues
scheduled scans. Resolve the endpoint issue and restart the worker to restore CLI access.

- **Windows:** Run the CLI in an elevated terminal. The local named pipe is
  `ThreatInventory` by default and grants access to Administrators, LocalSystem
  and the worker's own identity, as well as the configured service account if
  one is specified. Use `--pipe NAME` if the worker is
  configured with a different `ThreatInventory:ControlPipe:PipeName`. If a
  dedicated service account owns the pipe, set the CLI environment variable
  `ThreatInventory__ServiceAccount` to that account so the CLI can verify its
  identity before sending credentials.
- **Linux:** Run as root or the dedicated service account. The socket is
  service-owned with mode `0600` in a private directory, at
  `<DataDirectory>/control.sock` by default. When running the CLI as a different
  account than the worker, pass `--socket /trusted/service/path/control.sock`
  explicitly; the default path is relative to the CLI user's data directory.
  Set `ThreatInventory:ControlPipe:UnixSocketPath` on the worker to change the
  endpoint. Use a dedicated, service-owned `0700` directory under a trusted
  path, not a shared directory such as `/tmp`.

For example, `threatinv findings --severity high --json` lists high-severity
active findings. `threatinv secret set --smtp-password` prompts for the password
without echoing it. To automate provisioning, use `--from-stdin` and supply one
non-empty line per selected credential: SMTP password first, then MCP bearer
token if both are selected. Never put credential values in command arguments.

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

The intelligence scheduler processes alerts after saving each evaluation. It
uses `IStateStore.UpdateAsync` to preserve alert receipts and concurrent changes.

## Batch intelligence

At startup and every two hours by default, the worker evaluates the persisted
inventory and records vulnerable, end-of-life (including approaching EOL), and
outdated versions in local state. Vendor release metadata (Mozilla Firefox and
Google Chrome for the host platform) wins against comparable open metadata unless a newer
publication is available. The endoflife.date bulk snapshot also covers products
identified by catalog names or aliases; Jenkins LTS is compared with its
matched LTS cycle rather than the weekly release. CISA KEV enriches matched vulnerability
IDs and CVE aliases; KEV alone does not establish that an installed version is
affected. OSV notices listing upstream CVEs keep the notice as a single finding.

Discovery groups binaries beneath the most specific registered install
directory, and groups otherwise-unassigned binaries sharing an application
directory when their publishers do not conflict. Broad container directories
such as Program Files and `/usr` are not app roots. Findings stay attached to
the application, but intelligence checks every distinct version reported by
its registration or binaries.

Each run refreshes the Mozilla and Chrome release lists, the endoflife.date
product list, and CISA KEV before matching installed apps. Fuzzy matching
considers only products from the release and lifecycle lists or explicitly
configured for OSV. The public WinGet community catalog can add aliases and
publisher information for those products, but does not add products to check.
An exact WinGet name prevents a distinct product from matching by similarity
unless the WinGet publisher conflicts with the installed app's publisher.
Matching ignores architecture and locale suffixes and can match similar name
tokens. It uses the recorded publisher or, when missing, the embedded signing
certificate's subject name: a generic name needs a matching publisher, and
conflicting publishers are rejected. An embedded signer name is an identity
hint, not verification that a binary is trusted.

OSV queries only explicitly approved package coordinates, not arbitrary display
names, host paths, or the full inventory. Set, for example,
`Intelligence:OsvPackages:example:Ecosystem=npm` and
`Intelligence:OsvPackages:example:Name=example` for an installed product
canonically named `example`. Queries are deduplicated and sent in batches;
OSV returns IDs from the batch API. Each scan fetches details for up to 128
distinct matches; additional matches still produce findings, but may lack a
fixed version, CVE aliases, or advisory-specific severity. Incomplete advisory
details only prevent stale-finding resolution for the affected apps; an OSV
batch failure still prevents OSV-wide resolution.

### Optional NVD desktop vulnerability checks

Set `Intelligence:EnableNvd=true` in the service configuration to enable this
free NVD pilot. It checks curated Chrome, Firefox (including ESR), Blender and
LibreOffice identities when the existing release/lifecycle feeds cover them
and no OSV package mapping applies. Matching uses the locally discovered
version and corroborating publisher information; it does not send the
installed product, version, path or inventory to NVD. If a range or platform
requirement cannot be evaluated from local evidence, its result is unknown.

**No key is required.** Unless an NVD key is configured, requests use the
public limit of five requests per rolling 30 seconds, spaced at least 6.1
seconds apart. A free key raises the quota to 50 requests per 30 seconds.
To store one without exposing it on the command line, run
`threatinv secret set --nvd-api-key` and enter it at the prompt (or use
`--from-stdin` for noninteractive input). On Windows this uses the
DPAPI-protected secrets file; for an externally managed systemd credential,
set the optional `nvdApiKey` at its source. Run
`threatinv secret set --clear-nvd-api-key` to return to keyless operation
with a writable secrets store.

The first enabled run streams NVD's yearly archives and verifies their
metadata hashes; this may take several minutes. Subsequent syncs page through
modified CVEs no more often than every two hours and atomically store the
last verified checkpoint in a private index alongside the state file
(`state.json.nvd.json` by default). Failed or incomplete syncs leave prior
findings and snoozes intact for versions still installed. A confirmed
vulnerability is shown in local findings and can be enriched by CISA KEV,
but does not prove which version fixes it, change update recommendations,
or appear in the update-only MCP tools.

**This product uses data from the NVD API but is not endorsed or certified by the NVD.**

### Feed configuration

Bulk GET payloads and their HTTP validators are persisted in state for conditional
requests. The `Intelligence` section configures endpoints (`MozillaUrl`,
`ChromeUrl`, `EndOfLifeUrl`, `OsvBaseUrl`, `KevUrl`, `WingetCatalogUrl`), `RequestTimeout`
(20 seconds), `MaxResponseBytes` (8 MiB per response), and
`EndOfLifeWarningDays` (90). Runs are single-flight, and on-demand scan
requests are subject to `Schedule:TriggerCooldown` (default: five minutes).

`WingetCatalogUrl` defaults to Microsoft's public HTTPS WinGet source MSIX
(`https://cdn.winget.microsoft.com/cache/source.msix`). Because that
package is larger than ordinary feeds, it has its own 64 MiB download limit.
Only the extracted names and publishers are persisted; the worker checks for
updates daily and falls back to the last usable catalog when offline.

## MCP over Streamable HTTP

The worker serves MCP at `http://127.0.0.1:8765/mcp` by default. It uses
stateless Streamable HTTP only (no stdio or legacy SSE endpoint). Configure
`ThreatInventory:Mcp` to use a different loopback address or port. The defaults
are `ListenAddress=127.0.0.1`, `Port=8765`, `MaxConcurrentConnections=16`,
`MaxRequestBodyBytes=65536`, and `RequestsPerMinutePerToken=30`. Request
headers are capped at 8 KiB and 32 headers. Idle keep-alive connections and
incomplete headers time out after five seconds; request bodies must sustain
1 KiB/s after a three-second grace period. Clients sending a browser
`Origin` header are rejected. Standard ASP.NET Core URL settings do not
change the listener.

Generate a high-entropy token (for example, 32 random bytes encoded as 64 hex
characters). Run `threatinv secret set --mcp-bearer-token` as an administrator
to save it in the protected store without changing the existing SMTP password.
The CLI rejects tokens outside 32–512 characters or containing anything other
than ASCII letters, digits, and `-_.~+/=`.
For systemd `LoadCredential`, use `mcpBearerToken` at the
credential source. The worker reads the protected token at startup; restart
after provisioning or rotation. A missing or invalid token leaves MCP off.
If the listener cannot bind, monitoring and alerts continue without MCP.
Supply `Authorization: Bearer <token>` on every MCP request.
Never put the token in the URL, application configuration, or logs.

For a local client, use the loopback URL. For Mistral or Claude web connectors,
see the [NetBird Cloud Free MCP runbook](docs/netbird-mcp-runbook.md). The NetBird
proxy cannot dial Kestrel on loopback; opt in with `Mcp:EnableNetBirdOverlay=true`
and set `Mcp:ListenAddress` to the host's assigned NetBird IPv4 address. This mode
accepts requests only from socket peers in `100.64.0.0/10` and still requires the
bearer token. Keep the port closed on public and LAN interfaces.

| Tool | Purpose |
| --- | --- |
| `list_updates` | List actionable findings; optionally filter by `type` (`Vulnerability`, `EndOfLife`, `Outdated`, or `KEV`) and `minimumSeverity` (`Low` through `Critical`). Use `offset` and `limit` (1–100) to page. |
| `get_update_details` | Use the opaque `findingId` from the list to retrieve one actionable finding and its public feed freshness. |
| `trigger_scan` | Request an `intelligence` or `discovery` refresh by `kind` (default: intelligence). Returns acceptance immediately, not scan results; requests coalesce and cannot bypass cooldown or single-flight protection. Discovery requires platform support. |
| `snooze_finding` | Acknowledge one actionable finding using its `findingId`, an ISO 8601 `untilUtc` timestamp in the next 30 days, and a `reason` of 1–256 characters. An omitted UTC offset means UTC. Snoozes are saved locally; reasons are not returned. |

MCP never exposes full inventory, installation paths, registry keys, or host
identity. Output is limited to update identifiers, safe product and version
labels, severity, CVE/KEV and EOL information, public advisory links, and
public feed freshness. There are no installation, remediation or arbitrary
command tools; requesting scans and acknowledging findings do not modify
installed software.

## Deployment runtime

Framework-dependent worker deployments on Windows and Linux require the
[ASP.NET Core Runtime 10.0](https://dotnet.microsoft.com/download/dotnet/10.0).
The plain .NET Runtime alone does not include `Microsoft.AspNetCore.App`,
which the worker needs even when MCP is not configured. Verify that
`dotnet --list-runtimes` lists both `Microsoft.NETCore.App 10.0.x` and
`Microsoft.AspNetCore.App 10.0.x` for the worker's architecture.

## Releases

Prebuilt framework-dependent archives for Windows (`win-x64`, `win-arm64`) and
Ubuntu/Linux (`linux-x64`, `linux-arm64`) are published on
[GitHub Releases](https://github.com/frederik256/ThreatInventory/releases) with a
`SHA256SUMS.txt` manifest. Pushing a semantic version tag (`vX.Y.Z`) runs the
`Release` GitHub Actions workflow to package the worker, `threatinv` CLI,
documentation, and Windows installer script on `windows-latest` and
`ubuntu-latest`.

- **Windows:** Extract `ThreatInventory-<version>-win-<arch>.zip` and run the
  bundled installer from an elevated 64-bit PowerShell session:
  `.\scripts\windows\Install-ThreatInventory.ps1 -WorkerPublishPath .\worker -CliPublishPath .\cli`.
- **Ubuntu / Linux:** Extract `ThreatInventory-<version>-linux-<arch>.tar.gz` and
  run `./worker/ThreatInventory.Worker` (directly or under systemd) alongside
  `./cli/threatinv`.

## Install as a Windows service

Download a Windows release archive from
[GitHub Releases](https://github.com/frederik256/ThreatInventory/releases)
(which already contains `worker`, `cli`, and
`scripts\windows\Install-ThreatInventory.ps1`), or publish the worker and CLI
from the repo with the .NET 10 SDK, then run the installer from an elevated
64-bit PowerShell session on the Windows host. Use the host's RID (these
commands show x64). Deploy only trusted publish output.

```powershell
dotnet publish src/ThreatInventory.Worker -c Release -r win-x64 --self-contained false -o .\publish\worker
dotnet publish src/ThreatInventory.Cli -c Release -r win-x64 --self-contained false -o .\publish\cli
.\scripts\windows\Install-ThreatInventory.ps1 -WorkerPublishPath .\publish\worker -CliPublishPath .\publish\cli
```

The installer starts the automatic `ThreatInventory` service under
`NT SERVICE\ThreatInventory`, a virtual account with no password to manage.
SCM restarts it after failures. Worker binaries and `Worker\appsettings.json`
live under `%ProgramFiles%\ThreatInventory`; the CLI is in `Cli\threatinv.exe`
under the same root. Only Administrators and SYSTEM can write there.
The installer sets explicit paths under `%ProgramData%\ThreatInventory`:
`Data\state.json`, `Secrets\secrets.dat`, and a private `Logs` directory.
The worker logs to the Windows Application event log by default, not to that
directory. The service can modify its private storage and manage the state
and secrets ACLs, but gets no extra rights over the scanned filesystem.
The installer uses protected ACLs with only Administrators, SYSTEM, and the
service identity; it refuses preexisting directories it cannot trust.

In an elevated terminal, verify the service and CLI:

```powershell
Get-Service ThreatInventory
$env:ThreatInventory__ServiceAccount = 'NT SERVICE\ThreatInventory'
$cli = Join-Path $env:ProgramFiles 'ThreatInventory\Cli\threatinv.exe'
& $cli status
& $cli config
```

The installer sets the machine-level CLI identity; the explicit assignment
above also works in shells that were already open. Edit `Worker\appsettings.json`
as an administrator for non-secret settings and restart with
`Restart-Service ThreatInventory`. Use the CLI to provision secrets.
Rerun the same install command to refresh the binaries; it keeps the existing
non-secret settings and private data. To remove the service and published files:

```powershell
.\scripts\windows\Install-ThreatInventory.ps1 -Uninstall
```

Uninstall retains private ProgramData, including DPAPI secrets. It removes the
Program Files configuration and binaries only if the installer created that
directory and can verify ownership and ACLs. Otherwise it warns and leaves the
directory in place. Back up non-secret settings first if needed.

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
Mailpit container, use an elevated shell on Windows. The test temporarily
trusts its generated server certificate in the local machine root store on
Windows and removes it during cleanup.

```sh
dotnet test tests/ThreatInventory.IntegrationTests --configuration Release --filter FullyQualifiedName~SmtpAlertTests
```

GitHub Actions builds and runs unit tests on Windows and Ubuntu for pull
requests and pushes to `main`. Ubuntu runs the full Testcontainers integration
suite; Windows runs the same intelligence HTTP tests against standalone WireMock
because GitHub-hosted Windows runners do not support Linux containers. End-to-end
tests run in a separate Ubuntu job. Each job uploads its TRX test results.
