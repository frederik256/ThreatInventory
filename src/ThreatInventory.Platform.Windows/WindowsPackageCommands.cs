using System.ComponentModel;
using System.Diagnostics;
using System.Text;

namespace ThreatInventory.Platform.Windows;

internal interface IWindowsPackageCommands
{
    Task<string?> GetMsixAsync(CancellationToken cancellationToken);
    Task<string?> GetWingetAsync(CancellationToken cancellationToken);
}

internal sealed class WindowsPackageCommands : IWindowsPackageCommands
{
    private static string PowerShellPath => Path.Combine(Environment.SystemDirectory,
        "WindowsPowerShell", "v1.0", "powershell.exe");
    private const string Utf8Output = "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); ";
    private const int MaxOutputChars = 4 * 1024 * 1024;

    public Task<string?> GetMsixAsync(CancellationToken cancellationToken) =>
        RunAsync(PowerShellPath, cancellationToken, "-NoProfile", "-NonInteractive", "-Command", Utf8Output +
            "$ErrorActionPreference = 'Stop'; " +
            "$apps = try { Get-AppxPackage -AllUsers -PackageTypeFilter Main } " +
            "catch { Get-AppxPackage -PackageTypeFilter Main }; " +
            "ConvertTo-Json -Compress -InputObject @($apps | Select-Object Name,Publisher,InstallLocation," +
            "IsFramework,IsResourcePackage,NonRemovable,@{n='Version';e={$_.Version.ToString()}})");

    public async Task<string?> GetWingetAsync(CancellationToken cancellationToken)
    {
        var output = await RunAsync(PowerShellPath, cancellationToken, "-NoProfile", "-NonInteractive",
            "-Command", Utf8Output + "$ErrorActionPreference = 'Stop'; " +
            "(Get-AppxPackage -Name Microsoft.DesktopAppInstaller | Select-Object -First 1).InstallLocation");
        var location = output?.Trim();
        if (string.IsNullOrEmpty(location) || !Path.IsPathFullyQualified(location))
            return null;
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var protectedPath = Path.Combine(programFiles, "WindowsApps");
        if (!ScanPaths.Contains(protectedPath, Path.GetFullPath(location)))
            return null;

        return await RunAsync(Path.Combine(location, "winget.exe"), cancellationToken,
            ["list", "--source", "winget", "--disable-interactivity"], isWinget: true);
    }

    private static async Task<string?> RunAsync(string executable, CancellationToken cancellationToken,
        params string[] arguments) => await RunAsync(executable, cancellationToken, arguments, isWinget: false);

    private static async Task<string?> RunAsync(string executable, CancellationToken cancellationToken,
        string[] arguments, bool isWinget)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(45));
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo(executable)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                WorkingDirectory = Environment.SystemDirectory
            }
        };
        foreach (var argument in arguments)
            process.StartInfo.ArgumentList.Add(argument);

        try
        {
            if (!process.Start())
                return null;
        }
        catch (Win32Exception)
        {
            return null;
        }

        var output = ReadBoundedAsync(process.StandardOutput, timeout);
        var error = ReadBoundedAsync(process.StandardError, timeout);
        try
        {
            await process.WaitForExitAsync(timeout.Token);
            await Task.WhenAll(output, error);
            if (timeout.IsCancellationRequested)
            {
                cancellationToken.ThrowIfCancellationRequested();
                return null;
            }
            return process.ExitCode switch
            {
                0 => await output,
                unchecked((int)0x8A150014) when isWinget => "",
                _ => null
            };
        }
        catch (OperationCanceledException)
        {
            try { process.Kill(entireProcessTree: true); }
            catch (Exception ex) when (ex is InvalidOperationException or Win32Exception) { }
            await ((Task)Task.WhenAll(output, error)).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            cancellationToken.ThrowIfCancellationRequested();
            return null;
        }
    }

    private static async Task<string?> ReadBoundedAsync(StreamReader stream, CancellationTokenSource timeout)
    {
        var result = new StringBuilder();
        var buffer = new char[4096];
        int count;
        while ((count = await stream.ReadAsync(buffer, timeout.Token)) > 0)
        {
            if (count > MaxOutputChars - result.Length)
            {
                await timeout.CancelAsync();
                return null;
            }
            result.Append(buffer, 0, count);
        }
        return result.ToString();
    }
}
