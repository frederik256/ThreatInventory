using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using ThreatInventory.Core.Abstractions;

namespace ThreatInventory.Core.Secrets;

public sealed class FilePermissionEnforcer(string? serviceAccount = null) : IFilePermissionEnforcer
{
    private const UnixFileMode PrivateFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode PrivateDirectory = PrivateFile | UnixFileMode.UserExecute;

    public void EnsureDirectory(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            var directory = new DirectoryInfo(path);
            var security = new DirectorySecurity();
            SetWindowsRules(security, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit);
            if (!directory.Exists)
                directory.Create(security);
            RejectReparsePoint(path);
            directory.SetAccessControl(security);
        }
        else
        {
            Directory.CreateDirectory(path, PrivateDirectory);
            RejectReparsePoint(path);
            File.SetUnixFileMode(path, PrivateDirectory);
        }
    }

    public FileStream CreatePrivateFile(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            var security = new FileSecurity();
            SetWindowsRules(security, InheritanceFlags.None);
            return new FileInfo(path).Create(FileMode.CreateNew, FileSystemRights.Write,
                FileShare.None, 4096, FileOptions.Asynchronous, security);
        }

        return new FileStream(path, new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.None,
            Options = FileOptions.Asynchronous,
            UnixCreateMode = PrivateFile
        });
    }

    public void RestrictFile(string path)
    {
        var attributes = File.GetAttributes(path);
        RejectReparsePoint(attributes);
        if ((attributes & FileAttributes.Directory) != 0)
            throw new IOException("A ThreatInventory file path must not be a directory.");

        if (OperatingSystem.IsWindows())
        {
            var security = new FileSecurity();
            SetWindowsRules(security, InheritanceFlags.None);
            new FileInfo(path).SetAccessControl(security);
        }
        else
        {
            File.SetUnixFileMode(path, PrivateFile);
        }
    }

    private static void RejectReparsePoint(string path) => RejectReparsePoint(File.GetAttributes(path));

    private static void RejectReparsePoint(FileAttributes attributes)
    {
        if ((attributes & FileAttributes.ReparsePoint) != 0)
            throw new IOException("A ThreatInventory data path must not be a symbolic link or reparse point.");
    }

    [SupportedOSPlatform("windows")]
    private void SetWindowsRules(FileSystemSecurity security, InheritanceFlags inheritance)
    {
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        AddRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl);
        AddRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl);
        if (!string.IsNullOrWhiteSpace(serviceAccount))
            AddRule(new NTAccount(serviceAccount), FileSystemRights.Modify | FileSystemRights.ChangePermissions);

        void AddRule(IdentityReference account, FileSystemRights rights) =>
            security.AddAccessRule(new FileSystemAccessRule(account, rights, inheritance,
                PropagationFlags.None, AccessControlType.Allow));
    }
}
