using System.IO.Pipes;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Principal;
using ThreatInventory.Core.Configuration;

namespace ThreatInventory.Core.Control;

public sealed class ControlPipeClient(string? pipeName = null, string? socketPath = null, string? serviceAccount = null)
{
    public async Task<ControlResponse> SendAsync(ControlRequest request, CancellationToken cancellationToken = default)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(ControlProtocol.Timeout);
        var token = timeout.Token;
        var defaults = new ThreatInventoryOptions();
        if (OperatingSystem.IsWindows())
        {
            using var pipe = new NamedPipeClientStream(".", pipeName ?? defaults.ControlPipe.PipeName, PipeDirection.InOut,
                PipeOptions.Asynchronous, TokenImpersonationLevel.Anonymous);
            await pipe.ConnectAsync(token);
            VerifyPipeOwner(pipe, serviceAccount);
            return await ExchangeAsync(pipe, request, token);
        }
        if (OperatingSystem.IsLinux())
        {
            var path = Path.GetFullPath(socketPath ?? defaults.ResolvedUnixSocketPath);
            var entry = LinuxControlSocket.Stat(path);
            var directory = Path.GetDirectoryName(path)!;
            var parent = LinuxControlSocket.Stat(directory);
            if (entry is not { Type: LinuxControlSocket.SocketType, HasGroupOrOtherWrite: false } ||
                parent is not { Type: LinuxControlSocket.DirectoryType, IsPrivateDirectory: true } ||
                parent.Value.Uid != entry.Value.Uid ||
                socketPath is null && entry.Value.Uid != LinuxControlSocket.EffectiveUserId)
                throw new IOException("No private control socket was found at the configured path.");
            LinuxControlSocket.CheckAncestors(Path.GetDirectoryName(directory), entry.Value.Uid);
            using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            await socket.ConnectAsync(new UnixDomainSocketEndPoint(path), token);
            if (!LinuxControlSocket.HasPeer(socket, entry.Value.Uid))
                throw new UnauthorizedAccessException("The control socket owner does not match its server process.");
            using var stream = new NetworkStream(socket);
            return await ExchangeAsync(stream, request, token);
        }
        throw new PlatformNotSupportedException("Local control is supported on Windows and Linux.");
    }

    private static async Task<ControlResponse> ExchangeAsync(Stream stream, ControlRequest request, CancellationToken token)
    {
        await ControlProtocol.WriteAsync(stream, request, ControlProtocol.RequestLimit, token);
        return await ControlProtocol.ReadAsync<ControlResponse>(stream, ControlProtocol.ResponseLimit, token);
    }

    [SupportedOSPlatform("windows")]
    private static void VerifyPipeOwner(NamedPipeClientStream pipe, string? serviceAccount)
    {
        var owner = (SecurityIdentifier?)pipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier));
        using var user = WindowsIdentity.GetCurrent();
        if (owner is not null && (owner.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
            owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) || (user.User is { } sid && owner.Equals(sid)) ||
            !string.IsNullOrWhiteSpace(serviceAccount) && owner.Equals(new NTAccount(serviceAccount)
                .Translate(typeof(SecurityIdentifier)))))
            return;

        throw new UnauthorizedAccessException("The control pipe owner is not a trusted service identity.");
    }
}
