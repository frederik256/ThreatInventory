using System.Buffers.Binary;
using System.Globalization;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Text;

namespace ThreatInventory.Platform.Windows;

internal sealed record PeVersionInfo(string? ProductName, string? Vendor, string? ProductVersion, string? FileVersion)
{
    public string? Signer { get; init; }
}

internal interface IPeVersionInfoReader
{
    PeVersionInfo? Read(Stream file, int maxBytes);
}

internal sealed class PeVersionInfoReader : IPeVersionInfoReader
{
    public PeVersionInfo? Read(Stream file, int maxBytes)
    {
        using var stream = new BudgetStream(file, maxBytes);
        try
        {
            var position = stream.Position;
            var remaining = stream.Length - position;
            if (remaining < 2)
                return null;
            if (stream.ReadByte() != 'M' || stream.ReadByte() != 'Z')
                return null;
            stream.Position = position;
            using var pe = new PEReader(stream, PEStreamOptions.LeaveOpen, (int)Math.Min(remaining, int.MaxValue));
            var header = pe.PEHeaders.PEHeader;
            if (header is null || (pe.PEHeaders.CoffHeader.Characteristics & Characteristics.ExecutableImage) == 0)
                return null;
            var version = ReadVersionResource(stream, pe.PEHeaders, header.ResourceTableDirectory);
            if (version is not null)
            {
                var signer = ReadEmbeddedSigner(stream, header.CertificateTableDirectory);
                version = version with { Vendor = version.Vendor ?? signer, Signer = signer };
            }
            return version;
        }
        catch (Exception ex) when (ex is BadImageFormatException or EndOfStreamException or BudgetExceededException
            or ArgumentOutOfRangeException or OverflowException)
        {
            return null;
        }
    }

    private static PeVersionInfo? ReadVersionResource(BudgetStream stream, PEHeaders headers, DirectoryEntry directory)
    {
        if (directory.Size < 16 || !headers.TryGetDirectoryOffset(directory, out var start))
            return null;
        Span<byte> buffer = stackalloc byte[16];
        bool ReadDirectory(int offset, Span<byte> destination)
        {
            if (offset < 0 || offset > directory.Size - destination.Length)
                return false;
            stream.Position = (long)start + offset;
            stream.ReadExactly(destination);
            return true;
        }

        int? FindEntry(int offset, int? id)
        {
            Span<byte> entry = stackalloc byte[16];
            if (!ReadDirectory(offset, entry))
                return null;
            var named = U16(entry[12..]);
            var count = U16(entry[14..]);
            var first = (long)offset + 16 + named * 8;
            for (var index = 0; index < count && first + index * 8 <= directory.Size - 8; index++)
            {
                if (!ReadDirectory((int)(first + index * 8), entry[..8]))
                    return null;
                if (id is null || I32(entry) == id.Value)
                    return I32(entry[4..]);
            }
            return null;
        }

        var type = FindEntry(0, 16);
        var name = type is < 0 ? FindEntry(type.Value & int.MaxValue, null) : null;
        var language = name is < 0 ? FindEntry(name.Value & int.MaxValue, null) : null;
        if (language is null or < 0 || !ReadDirectory(language.Value, buffer))
            return null;
        var rva = I32(buffer);
        var length = I32(buffer[4..]);
        var sectionIndex = headers.GetContainingSectionIndex(rva);
        if (sectionIndex < 0 || length < 6 || length > ushort.MaxValue || length > stream.Remaining)
            return null;
        var section = headers.SectionHeaders[sectionIndex];
        var relativeOffset = (long)rva - section.VirtualAddress;
        if (relativeOffset < 0 || relativeOffset + length > section.SizeOfRawData || section.PointerToRawData < 0)
            return null;
        stream.Position = section.PointerToRawData + relativeOffset;
        var data = new byte[length];
        stream.ReadExactly(data);
        return ParseVersion(data);
    }

    private static PeVersionInfo? ParseVersion(ReadOnlySpan<byte> data)
    {
        if (!TryBlock(data, out var root) || root.Key != "VS_VERSION_INFO" || root.Type != 0)
            return null;
        string? product = null, vendor = null, productVersion = null, fileVersion = null;
        foreach (var group in Blocks(root.Children))
        {
            if (!TryBlock(root.Children[group..], out var strings) || strings.Key != "StringFileInfo")
                continue;
            foreach (var tableOffset in Blocks(strings.Children))
            {
                if (!TryBlock(strings.Children[tableOffset..], out var table))
                    continue;
                foreach (var entryOffset in Blocks(table.Children))
                {
                    if (!TryBlock(table.Children[entryOffset..], out var entry) || entry.Type != 1 ||
                        entry.Key is not ("ProductName" or "CompanyName" or "ProductVersion" or "FileVersion"))
                        continue;
                    var value = Encoding.Unicode.GetString(entry.Value).TrimEnd('\0').Trim();
                    if (value.Length == 0)
                        continue;
                    switch (entry.Key)
                    {
                        case "ProductName": product ??= value; break;
                        case "CompanyName": vendor ??= value; break;
                        case "ProductVersion": productVersion ??= value; break;
                        case "FileVersion": fileVersion ??= value; break;
                    }
                }
            }
        }
        if (root.Value.Length >= 52 && I32(root.Value) == unchecked((int)0xfeef04bd))
        {
            fileVersion ??= FixedVersion(root.Value[8..]);
            productVersion ??= FixedVersion(root.Value[16..]);
        }
        return fileVersion is null && productVersion is null ? null : new(product, vendor, productVersion, fileVersion);
    }

    private static string? ReadEmbeddedSigner(BudgetStream stream, DirectoryEntry directory)
    {
        if (directory.RelativeVirtualAddress <= 0 || directory.Size < 8 || directory.Size > stream.Remaining ||
            (long)directory.RelativeVirtualAddress + directory.Size > stream.Length)
            return null;
        try
        {
            stream.Position = directory.RelativeVirtualAddress;
            Span<byte> header = stackalloc byte[8];
            stream.ReadExactly(header);
            var length = I32(header);
            if (length <= 8 || length > directory.Size || U16(header[6..]) != 2)
                return null;
            var signature = new byte[length - 8];
            stream.ReadExactly(signature);
            var cms = new SignedCms();
            cms.Decode(signature);
            return cms.SignerInfos.Count == 0 ? null :
                cms.SignerInfos[0].Certificate?.GetNameInfo(
                    System.Security.Cryptography.X509Certificates.X509NameType.SimpleName, forIssuer: false);
        }
        catch (Exception ex) when (ex is CryptographicException or EndOfStreamException or BudgetExceededException)
        {
            return null;
        }
    }

    private static string FixedVersion(ReadOnlySpan<byte> data)
    {
        var high = I32(data);
        var low = I32(data[4..]);
        return string.Create(CultureInfo.InvariantCulture, $"{(uint)high >> 16}.{(ushort)high}.{(uint)low >> 16}.{(ushort)low}");
    }

    private static bool TryBlock(ReadOnlySpan<byte> data, out VersionBlock block)
    {
        block = default;
        if (data.Length < 6)
            return false;
        var length = U16(data);
        if (length < 8 || length > data.Length)
            return false;
        var type = U16(data[4..]);
        var valueLength = U16(data[2..]) * (type == 1 ? 2 : 1);
        for (var end = 6; end <= length - 2; end += 2)
        {
            if (U16(data[end..]) != 0)
                continue;
            var anchor = Math.Min(Align(end + 2), length);
            if (valueLength > length - anchor)
                return false;
            var children = Math.Min(Align(anchor + valueLength), length);
            block = new(Encoding.Unicode.GetString(data[6..end]), type,
                data.Slice(anchor, valueLength), data[children..length]);
            return true;
        }
        return false;
    }

    private static BlockOffsets Blocks(ReadOnlySpan<byte> bytes) => new(bytes);

    private ref struct BlockOffsets(ReadOnlySpan<byte> bytes)
    {
        private readonly ReadOnlySpan<byte> _bytes = bytes;
        private int _offset;
        public BlockOffsets GetEnumerator() => this;
        public int Current { get; private set; }
        public bool MoveNext()
        {
            if (_offset > _bytes.Length - 6)
                return false;
            var length = U16(_bytes[_offset..]);
            if (length < 8 || length > _bytes.Length - _offset)
                return false;
            Current = _offset;
            _offset += Align(length);
            return true;
        }
    }

    private readonly ref struct VersionBlock(string key, int type, ReadOnlySpan<byte> value, ReadOnlySpan<byte> children)
    {
        public string Key { get; } = key;
        public int Type { get; } = type;
        public ReadOnlySpan<byte> Value { get; } = value;
        public ReadOnlySpan<byte> Children { get; } = children;
    }

    private static int Align(int size) => (size + 3) & ~3;
    private static int U16(ReadOnlySpan<byte> data) => BinaryPrimitives.ReadUInt16LittleEndian(data);
    private static int I32(ReadOnlySpan<byte> data) => BinaryPrimitives.ReadInt32LittleEndian(data);

    private sealed class BudgetExceededException : Exception;

    private sealed class BudgetStream(Stream stream, int budget) : Stream
    {
        public int Remaining { get; private set; } = budget;
        public override bool CanRead => true;
        public override bool CanSeek => true;
        public override bool CanWrite => false;
        public override long Length => stream.Length;
        public override long Position { get => stream.Position; set => stream.Position = value; }
        public override long Seek(long offset, SeekOrigin origin) => stream.Seek(offset, origin);
        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
        public override int Read(Span<byte> buffer)
        {
            if (!buffer.IsEmpty && Remaining <= 0)
                throw new BudgetExceededException();
            var read = stream.Read(buffer[..Math.Min(buffer.Length, Math.Max(Remaining, 0))]);
            Remaining -= read;
            return read;
        }
        public override void Flush() => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
