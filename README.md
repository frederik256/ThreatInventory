# ThreatInventory

ThreatInventory is a C# worker service targeting .NET 10 LTS. The repository starts
with a service and CI scaffold; it does not yet perform inventory scans.

## Layout

- `src/ThreatInventory.Core`: platform-independent worker logic.
- `src/ThreatInventory.Worker`: executable host and service lifetime configuration.
  The same host supports the Windows Service Control Manager and Linux systemd
  when launched by them, or runs in the console for development.
- `tests/ThreatInventory.UnitTests`: xUnit tests of worker lifecycle behavior.
- `tests/ThreatInventory.IntegrationTests`: xUnit tests with
  [Testcontainers for .NET](https://dotnet.testcontainers.org/). The initial
  smoke test reaches an HTTP dependency in a disposable nginx container; nginx
  is not an application dependency.
- `tests/ThreatInventory.E2ETests`: xUnit smoke test that launches the built
  worker as a separate process and verifies startup. It runs without Docker
  because the worker has no external dependencies yet.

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
