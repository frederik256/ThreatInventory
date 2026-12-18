using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace ThreatInventory.Core.Control;

[SupportedOSPlatform("linux")]
internal static class LinuxControlSocket
{
    internal const int SocketType = 0xc000;
    internal const int DirectoryType = 0x4000;
    internal const int RegularFileType = 0x8000;

    internal static SocketEntry? Stat(string path)
    {
        const int atCurrentWorkingDirectory = -100;
        const int atSymlinkNoFollow = 0x100;
        const uint typeModeAndUid = 0x0b;
        if (statx(atCurrentWorkingDirectory, path, atSymlinkNoFollow, typeModeAndUid, out var stat) == 0 &&
            (stat.Mask & typeModeAndUid) == typeModeAndUid)
            return new SocketEntry(stat.Mode, stat.Uid);
        if (Marshal.GetLastPInvokeError() == 2)
            return null;
        throw new IOException("Could not inspect the control socket path.");
    }

    internal static uint EffectiveUserId => geteuid();

    internal static void CheckAncestors(string? path, uint serviceUid)
    {
        for (; path is not null; path = Path.GetDirectoryName(path))
        {
            if (Stat(path) is { } entry &&
                (entry.Type != DirectoryType || (entry.Uid != 0 && entry.Uid != serviceUid) ||
                    (entry.HasGroupOrOtherWrite && !entry.IsSticky)))
                throw new IOException("The control socket path has an untrusted ancestor directory.");
        }
    }

    internal static bool HasPeer(Socket socket, uint expectedUid)
    {
        const int solSocket = 1;
        const int soPeerCred = 17;
        uint size = (uint)Marshal.SizeOf<Credentials>();
        return getsockopt(socket.Handle.ToInt32(), solSocket, soPeerCred, out var credentials, ref size) == 0 &&
            size == Marshal.SizeOf<Credentials>() && credentials.Uid == expectedUid;
    }

    internal readonly record struct SocketEntry(ushort Mode, uint Uid)
    {
        internal int Type => Mode & 0xf000;
        internal bool HasGroupOrOtherWrite => (Mode & 0x12) != 0;
        internal bool IsSticky => (Mode & 0x200) != 0;
        internal bool IsPrivateDirectory => (Mode & 0x1ff) == 0x1c0;
    }

    [StructLayout(LayoutKind.Explicit, Size = 256)]
    private struct Statx
    {
        [FieldOffset(0)] public uint Mask;
        [FieldOffset(20)] public uint Uid;
        [FieldOffset(28)] public ushort Mode;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Credentials
    {
        public int Pid;
        public uint Uid;
        public uint Gid;
    }

    [DllImport("libc", SetLastError = true)]
    private static extern int statx(int directory, [MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags,
        uint mask, out Statx stat);

    [DllImport("libc")]
    private static extern uint geteuid();

    [DllImport("libc")]
    private static extern int getsockopt(int socket, int level, int option, out Credentials credentials, ref uint size);
}
