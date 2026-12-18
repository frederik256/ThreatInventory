using System.Runtime.Versioning;
using System.Security.Cryptography;
using ThreatInventory.Core.Abstractions;

namespace ThreatInventory.Core.Secrets;

[SupportedOSPlatform("windows")]
public sealed class DpapiSecretsProtector : ISecretsProtector
{
    public byte[] Protect(byte[] plaintext) =>
        ProtectedData.Protect(plaintext, optionalEntropy: null, DataProtectionScope.LocalMachine);

    public byte[] Unprotect(byte[] ciphertext) =>
        ProtectedData.Unprotect(ciphertext, optionalEntropy: null, DataProtectionScope.LocalMachine);
}

[SupportedOSPlatform("linux")]
public sealed class LinuxSecretsProtector : ISecretsProtector
{
    public byte[] Protect(byte[] plaintext) => (byte[])plaintext.Clone();
    public byte[] Unprotect(byte[] ciphertext) => (byte[])ciphertext.Clone();
}
