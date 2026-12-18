using System.IO.Pipes;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Configuration;

namespace ThreatInventory.Core.Control;

public sealed class ControlPipeServer(IOptions<ThreatInventoryOptions> options, IFilePermissionEnforcer permissions,
    ControlCommandHandler handler, ILogger<ControlPipeServer> logger) : BackgroundService
{
    private const int MaxClients = 4;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            if (OperatingSystem.IsWindows())
                await RunWindowsAsync(stoppingToken);
            else if (OperatingSystem.IsLinux())
                await RunLinuxAsync(stoppingToken);
            else
                throw new PlatformNotSupportedException("Local control is supported on Windows and Linux.");
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { }
        catch (Exception ex) when (ex is IOException or SocketException or UnauthorizedAccessException)
        {
            logger.LogError(ex, "Local admin control could not start; continuing without the control endpoint.");
        }
    }

    [SupportedOSPlatform("windows")]
    private async Task RunWindowsAsync(CancellationToken token)
    {
        var settings = options.Value;
        var security = new PipeSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
            PipeAccessRights.FullControl, AccessControlType.Deny));
        Grant(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
        Grant(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null));
        using (var identity = WindowsIdentity.GetCurrent())
        {
            if (identity.User is { } sid)
                Grant(sid);
        }
        if (!string.IsNullOrWhiteSpace(settings.ServiceAccount))
            Grant(new NTAccount(settings.ServiceAccount));

        var pipes = new List<NamedPipeServerStream>(MaxClients);
        try
        {
            for (var i = 0; i < MaxClients; i++)
            {
                var mode = PipeOptions.Asynchronous | (i == 0 ? PipeOptions.FirstPipeInstance : 0);
                pipes.Add(NamedPipeServerStreamAcl.Create(settings.ControlPipe.PipeName, PipeDirection.InOut,
                    MaxClients, PipeTransmissionMode.Byte, mode, 0, 0, security));
            }
            logger.LogInformation("Local admin control is listening.");
            await Task.WhenAll(pipes.Select(ServePipeAsync));
        }
        finally
        {
            foreach (var pipe in pipes)
                await pipe.DisposeAsync();
        }

        void Grant(IdentityReference identity) =>
            security.AddAccessRule(new PipeAccessRule(identity, PipeAccessRights.FullControl, AccessControlType.Allow));

        async Task ServePipeAsync(NamedPipeServerStream pipe)
        {
            while (!token.IsCancellationRequested)
            {
                await pipe.WaitForConnectionAsync(token);
                try
                {
                    await ServeAsync(pipe, token);
                    if (pipe.IsConnected)
                        await WaitForPipeClientToCloseAsync(pipe, token);
                }
                finally { pipe.Disconnect(); }
            }
        }
    }

    private static async Task WaitForPipeClientToCloseAsync(NamedPipeServerStream pipe, CancellationToken stoppingToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(2));
        var buffer = new byte[1];
        try
        {
            while (await pipe.ReadAsync(buffer, timeout.Token) != 0) { }
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException) { }
    }

    [SupportedOSPlatform("linux")]
    private async Task RunLinuxAsync(CancellationToken token)
    {
        var settings = options.Value;
        var path = Path.GetFullPath(settings.ResolvedUnixSocketPath);
        var endpoint = new UnixDomainSocketEndPoint(path);
        var parent = Path.GetDirectoryName(path)!;
        var uid = LinuxControlSocket.EffectiveUserId;
        LinuxControlSocket.CheckAncestors(Path.GetDirectoryName(parent), uid);
        if (parent == Path.GetPathRoot(path) || LinuxControlSocket.Stat(parent) is { } directory &&
            (directory.Type != LinuxControlSocket.DirectoryType || directory.Uid != uid || directory.HasGroupOrOtherWrite ||
                !directory.IsPrivateDirectory && parent != Path.TrimEndingDirectorySeparator(Path.GetFullPath(settings.DataDirectory))))
            throw new IOException("The control socket requires a trusted, service-owned parent directory.");
        permissions.EnsureDirectory(parent);

        var lockPath = path + ".lock";
        if (LinuxControlSocket.Stat(lockPath) is { } existingLock &&
            (existingLock.Type != LinuxControlSocket.RegularFileType || existingLock.Uid != uid))
            throw new IOException("The control socket lock path is not a service-owned file.");
        using var socketLock = new FileStream(lockPath, new FileStreamOptions
        {
            Mode = FileMode.OpenOrCreate,
            Access = FileAccess.ReadWrite,
            Share = FileShare.None,
            UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite
        });
        if (LinuxControlSocket.Stat(path) is { } existing)
        {
            if (existing.Type != LinuxControlSocket.SocketType || existing.Uid != uid)
                throw new IOException("The control socket path is not a service-owned socket.");
            File.Delete(path);
        }

        using var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        listener.Bind(endpoint);
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        listener.Listen(MaxClients);
        logger.LogInformation("Local admin control is listening.");
        await Task.WhenAll(Enumerable.Range(0, MaxClients).Select(_ => AcceptClientsAsync()));

        async Task AcceptClientsAsync()
        {
            while (!token.IsCancellationRequested)
            {
                var client = await listener.AcceptAsync(token);
                using var stream = new NetworkStream(client, ownsSocket: true);
                await ServeAsync(stream, token);
            }
        }
    }

    private async Task ServeAsync(Stream stream, CancellationToken stoppingToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        timeout.CancelAfter(ControlProtocol.Timeout);
        var token = timeout.Token;
        try
        {
            ControlResult response;
            try
            {
                var request = await ControlProtocol.ReadAsync<ControlRequest>(stream, ControlProtocol.RequestLimit, token);
                response = await handler.HandleAsync(request, token);
            }
            catch (Exception ex) when (ex is JsonException or InvalidDataException)
            {
                response = ControlResult.Failure("Invalid control request.");
            }
            try { await ControlProtocol.WriteAsync(stream, response, ControlProtocol.ResponseLimit, token); }
            catch (InvalidDataException)
            {
                await ControlProtocol.WriteAsync(stream,
                    ControlResult.Failure("The response is too large. Try using more specific filters."),
                    ControlProtocol.ResponseLimit, token);
            }
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException) { }
    }
}
