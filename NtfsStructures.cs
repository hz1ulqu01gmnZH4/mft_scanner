using System.Buffers.Binary;
using System.Text;

namespace MftScanner;

internal static class NtfsConstants
{
    public const uint AttributeList = 0x20;
    public const uint FileName = 0x30;
    public const uint Data = 0x80;
    public const uint End = 0xFFFFFFFF;
    public const ulong FileReferenceNumberMask = 0x0000FFFFFFFFFFFFUL;
}

internal enum FileNameNamespace : byte
{
    Posix = 0,
    Win32 = 1,
    Dos = 2,
    Win32AndDos = 3
}

internal readonly record struct DataRun(long LogicalClusterNumber, long ClusterCount);

internal sealed record FileNameAttribute(
    ulong ParentFileReference,
    string Name,
    FileNameNamespace Namespace,
    long AllocatedSize,
    long RealSize)
{
    public ulong ParentRecordNumber => ParentFileReference & NtfsConstants.FileReferenceNumberMask;
}

internal sealed record DataAttribute(
    string? Name,
    ulong LowestVcn,
    ulong? HighestVcn,
    long LogicalSize,
    long InitializedSize,
    IReadOnlyList<DataRun> Runs);

internal sealed record AttributeListEntry(
    uint AttributeType,
    string? Name,
    ulong LowestVcn,
    ulong SegmentFileReference,
    ushort AttributeId)
{
    public ulong SegmentRecordNumber => SegmentFileReference & NtfsConstants.FileReferenceNumberMask;
}

internal sealed record AttributeListAttribute(
    long LogicalSize,
    IReadOnlyList<DataRun> Runs,
    IReadOnlyList<AttributeListEntry> Entries);

internal sealed class MftRecord
{
    public MftRecord(
        long recordNumber,
        ushort sequenceNumber,
        bool inUse,
        bool isDirectory,
        ulong baseFileReference)
    {
        RecordNumber = recordNumber;
        SequenceNumber = sequenceNumber;
        InUse = inUse;
        IsDirectory = isDirectory;
        BaseFileReference = baseFileReference;
    }

    public long RecordNumber { get; }

    public ushort SequenceNumber { get; }

    public bool InUse { get; }

    public bool IsDirectory { get; }

    public ulong BaseFileReference { get; }

    public bool IsExtensionRecord => BaseFileReference != 0;

    public bool HasAttributeList { get; private set; }

    public List<FileNameAttribute> FileNames { get; } = [];

    public List<DataAttribute> DataAttributes { get; } = [];

    public List<AttributeListAttribute> AttributeListAttributes { get; } = [];

    public void MarkAttributeListPresent()
    {
        HasAttributeList = true;
    }
}

internal sealed record NtfsBootSector(
    int BytesPerSector,
    int SectorsPerCluster,
    int BytesPerCluster,
    long MftLogicalClusterNumber,
    int FileRecordSize)
{
    public long MftStartOffset => checked(MftLogicalClusterNumber * (long)BytesPerCluster);

    public static NtfsBootSector Parse(ReadOnlySpan<byte> sector)
    {
        if (sector.Length < 512)
        {
            throw new InvalidDataException("NTFS boot sector read returned fewer than 512 bytes.");
        }

        string oemId = Encoding.ASCII.GetString(sector.Slice(3, 8));
        if (oemId != "NTFS    ")
        {
            throw new InvalidDataException($"Volume boot sector OEM ID is '{oemId}', expected 'NTFS    '.");
        }

        int bytesPerSector = BinaryPrimitives.ReadUInt16LittleEndian(sector.Slice(11, 2));
        int sectorsPerCluster = sector[13];
        long mftLogicalClusterNumber = BinaryPrimitives.ReadInt64LittleEndian(sector.Slice(48, 8));
        sbyte clustersPerFileRecord = unchecked((sbyte)sector[64]);

        if (bytesPerSector <= 0 || !IsPowerOfTwo(bytesPerSector))
        {
            throw new InvalidDataException($"Invalid NTFS bytes-per-sector value: {bytesPerSector}.");
        }

        if (sectorsPerCluster <= 0 || !IsPowerOfTwo(sectorsPerCluster))
        {
            throw new InvalidDataException($"Invalid NTFS sectors-per-cluster value: {sectorsPerCluster}.");
        }

        int bytesPerCluster = checked(bytesPerSector * sectorsPerCluster);
        int fileRecordSize;
        if (clustersPerFileRecord < 0)
        {
            int recordSizeExponent = -clustersPerFileRecord;
            if (recordSizeExponent is < 9 or > 30)
            {
                throw new InvalidDataException(
                    $"Invalid NTFS file-record size exponent: {recordSizeExponent}.");
            }

            fileRecordSize = checked(1 << recordSizeExponent);
        }
        else
        {
            fileRecordSize = checked(clustersPerFileRecord * bytesPerCluster);
        }

        if (fileRecordSize <= 0 || fileRecordSize % bytesPerSector != 0)
        {
            throw new InvalidDataException(
                $"Invalid NTFS file-record size: {fileRecordSize} bytes for {bytesPerSector}-byte sectors.");
        }

        if (mftLogicalClusterNumber <= 0)
        {
            throw new InvalidDataException($"Invalid $MFT logical cluster number: {mftLogicalClusterNumber}.");
        }

        return new NtfsBootSector(
            bytesPerSector,
            sectorsPerCluster,
            bytesPerCluster,
            mftLogicalClusterNumber,
            fileRecordSize);
    }

    private static bool IsPowerOfTwo(int value)
    {
        return (value & (value - 1)) == 0;
    }
}

internal static class MftRecordParser
{
    private const uint FileSignature = 0x454C4946;

    /// <summary>
    /// Returns true when the record begins with the NTFS "FILE" signature. Records below the
    /// $MFT high-water mark that have never been allocated (or were freed and zeroed) carry a
    /// zero or other non-"FILE" signature; callers skip those rather than treating them as files.
    /// </summary>
    public static bool HasFileSignature(ReadOnlySpan<byte> recordBytes, out string signature)
    {
        if (recordBytes.Length < 4)
        {
            signature = string.Empty;
            return false;
        }

        uint value = BinaryPrimitives.ReadUInt32LittleEndian(recordBytes[..4]);
        signature = FormatSignature(value);
        return value == FileSignature;
    }

    public static MftRecord Parse(long recordNumber, byte[] recordBytes, int bytesPerSector)
    {
        ArgumentNullException.ThrowIfNull(recordBytes);
        if (recordBytes.Length < 48)
        {
            throw new InvalidDataException($"MFT record {recordNumber} is too small: {recordBytes.Length} bytes.");
        }

        Span<byte> record = recordBytes.AsSpan();
        uint signature = BinaryPrimitives.ReadUInt32LittleEndian(record[..4]);
        if (signature != FileSignature)
        {
            throw new InvalidDataException(
                $"MFT record {recordNumber} has signature '{FormatSignature(signature)}', expected 'FILE'.");
        }

        ApplyFixup(recordNumber, record, bytesPerSector);

        ushort sequenceNumber = ReadUInt16(record, 0x10);
        ushort firstAttributeOffset = ReadUInt16(record, 0x14);
        ushort flags = ReadUInt16(record, 0x16);
        bool inUse = (flags & 0x0001) != 0;
        bool isDirectory = (flags & 0x0002) != 0;
        ulong baseFileReference = ReadUInt64(record, 0x20);

        var parsed = new MftRecord(recordNumber, sequenceNumber, inUse, isDirectory, baseFileReference);
        if (!inUse)
        {
            return parsed;
        }

        uint bytesInUseValue = BinaryPrimitives.ReadUInt32LittleEndian(record.Slice(0x18, 4));
        if (bytesInUseValue > record.Length)
        {
            throw new InvalidDataException(
                $"MFT record {recordNumber} reports {bytesInUseValue} bytes in use, exceeding record size {record.Length}.");
        }

        int bytesInUse = checked((int)bytesInUseValue);
        if (firstAttributeOffset < 0x30 || firstAttributeOffset >= bytesInUse)
        {
            throw new InvalidDataException(
                $"MFT record {recordNumber} has invalid first attribute offset {firstAttributeOffset}.");
        }

        ParseAttributes(recordNumber, record, firstAttributeOffset, bytesInUse, parsed);
        return parsed;
    }

    private static void ApplyFixup(long recordNumber, Span<byte> record, int bytesPerSector)
    {
        ushort usaOffset = ReadUInt16(record, 0x04);
        ushort usaCount = ReadUInt16(record, 0x06);
        int expectedUsaCount = record.Length / bytesPerSector + 1;

        if (record.Length % bytesPerSector != 0)
        {
            throw new InvalidDataException(
                $"MFT record {recordNumber} size {record.Length} is not a multiple of sector size {bytesPerSector}.");
        }

        if (usaCount != expectedUsaCount)
        {
            throw new InvalidDataException(
                $"MFT record {recordNumber} update-sequence count is {usaCount}, expected {expectedUsaCount}.");
        }

        int usaByteLength = checked(usaCount * 2);
        if (usaOffset < 0x08 || usaOffset + usaByteLength > record.Length)
        {
            throw new InvalidDataException(
                $"MFT record {recordNumber} has invalid update-sequence array at offset {usaOffset}.");
        }

        ushort updateSequenceNumber = ReadUInt16(record, usaOffset);
        for (int i = 0; i < usaCount - 1; i++)
        {
            int sectorTrailerOffset = ((i + 1) * bytesPerSector) - 2;
            ushort stored = ReadUInt16(record, sectorTrailerOffset);
            if (stored != updateSequenceNumber)
            {
                throw new InvalidDataException(
                    $"MFT record {recordNumber} failed fixup at sector {i}: found 0x{stored:X4}, expected 0x{updateSequenceNumber:X4}.");
            }

            ushort replacement = ReadUInt16(record, usaOffset + ((i + 1) * 2));
            BinaryPrimitives.WriteUInt16LittleEndian(record.Slice(sectorTrailerOffset, 2), replacement);
        }
    }

    private static void ParseAttributes(
        long recordNumber,
        Span<byte> record,
        int firstAttributeOffset,
        int bytesInUse,
        MftRecord parsed)
    {
        int offset = firstAttributeOffset;
        while (offset + 8 <= bytesInUse)
        {
            uint type = ReadUInt32(record, offset);
            if (type == NtfsConstants.End)
            {
                return;
            }

            uint lengthValue = ReadUInt32(record, offset + 4);
            if (lengthValue < 16)
            {
                throw new InvalidDataException(
                    $"MFT record {recordNumber} has attribute 0x{type:X} with invalid length {lengthValue}.");
            }

            int length = checked((int)lengthValue);
            int attributeEnd = checked(offset + length);
            if (attributeEnd > bytesInUse)
            {
                throw new InvalidDataException(
                    $"MFT record {recordNumber} attribute 0x{type:X} extends past the record's used bytes.");
            }

            byte nonResident = record[offset + 8];
            string? attributeName = ReadAttributeName(recordNumber, record, offset, length);

            switch (type)
            {
                case NtfsConstants.AttributeList:
                    parsed.MarkAttributeListPresent();
                    parsed.AttributeListAttributes.Add(
                        ParseAttributeListAttribute(recordNumber, record, offset, attributeEnd, nonResident));
                    break;
                case NtfsConstants.FileName:
                    if (nonResident != 0)
                    {
                        throw new InvalidDataException($"MFT record {recordNumber} contains a non-resident $FILE_NAME attribute.");
                    }

                    parsed.FileNames.Add(ParseFileNameAttribute(recordNumber, record, offset, attributeEnd));
                    break;
                case NtfsConstants.Data:
                    parsed.DataAttributes.Add(ParseDataAttribute(recordNumber, record, offset, attributeEnd, attributeName, nonResident));
                    break;
            }

            offset = attributeEnd;
        }

        throw new InvalidDataException($"MFT record {recordNumber} ended before the attribute terminator.");
    }

    private static string? ReadAttributeName(Span<byte> record, int attributeOffset, int attributeLength)
    {
        byte nameLength = record[attributeOffset + 9];
        if (nameLength == 0)
        {
            return null;
        }

        ushort nameOffset = ReadUInt16(record, attributeOffset + 10);
        int nameByteLength = checked(nameLength * 2);
        if (nameOffset < 16 || nameOffset + nameByteLength > attributeLength)
        {
            throw new InvalidDataException("Attribute name points outside the attribute.");
        }

        return Encoding.Unicode.GetString(record.Slice(attributeOffset + nameOffset, nameByteLength));
    }

    private static string? ReadAttributeName(
        long recordNumber,
        Span<byte> record,
        int attributeOffset,
        int attributeLength)
    {
        try
        {
            return ReadAttributeName(record, attributeOffset, attributeLength);
        }
        catch (InvalidDataException ex)
        {
            throw new InvalidDataException($"MFT record {recordNumber}: {ex.Message}", ex);
        }
    }

    private static FileNameAttribute ParseFileNameAttribute(
        long recordNumber,
        Span<byte> record,
        int attributeOffset,
        int attributeEnd)
    {
        uint valueLengthValue = ReadUInt32(record, attributeOffset + 16);
        ushort valueOffset = ReadUInt16(record, attributeOffset + 20);
        int valueLength = checked((int)valueLengthValue);
        int valueStart = checked(attributeOffset + valueOffset);
        int valueEnd = checked(valueStart + valueLength);

        if (valueOffset < 24 || valueEnd > attributeEnd)
        {
            throw new InvalidDataException($"MFT record {recordNumber} has a $FILE_NAME value outside its attribute.");
        }

        if (valueLength < 66)
        {
            throw new InvalidDataException($"MFT record {recordNumber} has a short $FILE_NAME value: {valueLength} bytes.");
        }

        ulong parentReference = ReadUInt64(record, valueStart);
        long allocatedSize = ReadInt64(record, valueStart + 40);
        long realSize = ReadInt64(record, valueStart + 48);
        byte fileNameLength = record[valueStart + 64];
        var fileNameNamespace = (FileNameNamespace)record[valueStart + 65];
        int fileNameByteLength = checked(fileNameLength * 2);

        if (66 + fileNameByteLength > valueLength)
        {
            throw new InvalidDataException($"MFT record {recordNumber} has a truncated $FILE_NAME string.");
        }

        string fileName = Encoding.Unicode.GetString(record.Slice(valueStart + 66, fileNameByteLength));
        return new FileNameAttribute(parentReference, fileName, fileNameNamespace, allocatedSize, realSize);
    }

    private static DataAttribute ParseDataAttribute(
        long recordNumber,
        Span<byte> record,
        int attributeOffset,
        int attributeEnd,
        string? attributeName,
        byte nonResident)
    {
        if (nonResident == 0)
        {
            uint valueLengthValue = ReadUInt32(record, attributeOffset + 16);
            ushort valueOffset = ReadUInt16(record, attributeOffset + 20);
            int valueLength = checked((int)valueLengthValue);
            int valueStart = checked(attributeOffset + valueOffset);
            int valueEnd = checked(valueStart + valueLength);

            if (valueOffset < 24 || valueEnd > attributeEnd)
            {
                throw new InvalidDataException($"MFT record {recordNumber} has a resident $DATA value outside its attribute.");
            }

            return new DataAttribute(
                attributeName,
                LowestVcn: 0,
                HighestVcn: null,
                LogicalSize: valueLength,
                InitializedSize: valueLength,
                Runs: []);
        }

        if (attributeEnd - attributeOffset < 64)
        {
            throw new InvalidDataException($"MFT record {recordNumber} has a short non-resident $DATA attribute.");
        }

        ulong lowestVcn = ReadUInt64(record, attributeOffset + 16);
        ulong highestVcn = ReadUInt64(record, attributeOffset + 24);
        ushort runListOffset = ReadUInt16(record, attributeOffset + 32);
        long logicalSize = ReadInt64(record, attributeOffset + 48);
        long initializedSize = ReadInt64(record, attributeOffset + 56);

        if (logicalSize < 0)
        {
            throw new InvalidDataException($"MFT record {recordNumber} has a negative $DATA logical size.");
        }

        if (initializedSize < 0)
        {
            throw new InvalidDataException($"MFT record {recordNumber} has a negative $DATA initialized size.");
        }

        if (initializedSize > logicalSize)
        {
            throw new InvalidDataException(
                $"MFT record {recordNumber} has $DATA initialized size {initializedSize}, exceeding logical size {logicalSize}.");
        }

        if (runListOffset < 64 || attributeOffset + runListOffset >= attributeEnd)
        {
            throw new InvalidDataException($"MFT record {recordNumber} has an invalid $DATA run-list offset.");
        }

        IReadOnlyList<DataRun> runs = ParseDataRuns(recordNumber, record, attributeOffset + runListOffset, attributeEnd);
        return new DataAttribute(attributeName, lowestVcn, highestVcn, logicalSize, initializedSize, runs);
    }

    private static AttributeListAttribute ParseAttributeListAttribute(
        long recordNumber,
        Span<byte> record,
        int attributeOffset,
        int attributeEnd,
        byte nonResident)
    {
        if (nonResident == 0)
        {
            uint valueLengthValue = ReadUInt32(record, attributeOffset + 16);
            ushort valueOffset = ReadUInt16(record, attributeOffset + 20);
            int valueLength = checked((int)valueLengthValue);
            int valueStart = checked(attributeOffset + valueOffset);
            int valueEnd = checked(valueStart + valueLength);

            if (valueOffset < 24 || valueEnd > attributeEnd)
            {
                throw new InvalidDataException(
                    $"MFT record {recordNumber} has a resident $ATTRIBUTE_LIST value outside its attribute.");
            }

            IReadOnlyList<AttributeListEntry> entries =
                ParseAttributeListEntries(recordNumber, record.Slice(valueStart, valueLength));
            return new AttributeListAttribute(LogicalSize: valueLength, Runs: [], entries);
        }

        if (attributeEnd - attributeOffset < 64)
        {
            throw new InvalidDataException($"MFT record {recordNumber} has a short non-resident $ATTRIBUTE_LIST attribute.");
        }

        ushort runListOffset = ReadUInt16(record, attributeOffset + 32);
        long logicalSize = ReadInt64(record, attributeOffset + 48);

        if (logicalSize < 0)
        {
            throw new InvalidDataException($"MFT record {recordNumber} has a negative $ATTRIBUTE_LIST logical size.");
        }

        if (runListOffset < 64 || attributeOffset + runListOffset >= attributeEnd)
        {
            throw new InvalidDataException($"MFT record {recordNumber} has an invalid $ATTRIBUTE_LIST run-list offset.");
        }

        IReadOnlyList<DataRun> runs = ParseDataRuns(recordNumber, record, attributeOffset + runListOffset, attributeEnd);
        return new AttributeListAttribute(logicalSize, runs, Entries: []);
    }

    public static IReadOnlyList<AttributeListEntry> ParseAttributeListEntries(
        long recordNumber,
        ReadOnlySpan<byte> value)
    {
        var entries = new List<AttributeListEntry>();
        int offset = 0;
        while (offset < value.Length)
        {
            if (value.Length - offset < 26)
            {
                throw new InvalidDataException(
                    $"MFT record {recordNumber} has a truncated $ATTRIBUTE_LIST entry at byte {offset}.");
            }

            uint attributeType = ReadUInt32(value, offset);
            ushort entryLength = ReadUInt16(value, offset + 4);
            byte nameLength = value[offset + 6];
            byte nameOffset = value[offset + 7];
            ulong lowestVcn = ReadUInt64(value, offset + 8);
            ulong segmentFileReference = ReadUInt64(value, offset + 16);
            ushort attributeId = ReadUInt16(value, offset + 24);

            if (entryLength < 26)
            {
                throw new InvalidDataException(
                    $"MFT record {recordNumber} has a $ATTRIBUTE_LIST entry with invalid length {entryLength}.");
            }

            if (offset + entryLength > value.Length)
            {
                throw new InvalidDataException(
                    $"MFT record {recordNumber} has a $ATTRIBUTE_LIST entry extending past the attribute value.");
            }

            string? name = null;
            if (nameLength > 0)
            {
                int nameByteLength = checked(nameLength * 2);
                if (nameOffset < 26 || nameOffset + nameByteLength > entryLength)
                {
                    throw new InvalidDataException(
                        $"MFT record {recordNumber} has a $ATTRIBUTE_LIST entry name outside the entry.");
                }

                name = Encoding.Unicode.GetString(value.Slice(offset + nameOffset, nameByteLength));
            }

            entries.Add(new AttributeListEntry(attributeType, name, lowestVcn, segmentFileReference, attributeId));
            offset += entryLength;
        }

        return entries;
    }

    private static IReadOnlyList<DataRun> ParseDataRuns(
        long recordNumber,
        Span<byte> record,
        int runListOffset,
        int attributeEnd)
    {
        var runs = new List<DataRun>();
        long currentLcn = 0;
        int offset = runListOffset;

        while (offset < attributeEnd)
        {
            byte header = record[offset++];
            if (header == 0)
            {
                return runs;
            }

            int lengthByteCount = header & 0x0F;
            int offsetByteCount = (header >> 4) & 0x0F;
            if (lengthByteCount is < 1 or > 8 || offsetByteCount > 8)
            {
                throw new InvalidDataException(
                    $"MFT record {recordNumber} has an invalid data-run header 0x{header:X2}.");
            }

            if (offset + lengthByteCount + offsetByteCount > attributeEnd)
            {
                throw new InvalidDataException($"MFT record {recordNumber} has a truncated data run.");
            }

            long clusterCount = ReadUnsignedVariableLength(record.Slice(offset, lengthByteCount));
            offset += lengthByteCount;

            long lcnDelta = ReadSignedVariableLength(record.Slice(offset, offsetByteCount));
            offset += offsetByteCount;

            if (clusterCount <= 0)
            {
                throw new InvalidDataException($"MFT record {recordNumber} has a non-positive data-run length.");
            }

            if (offsetByteCount == 0)
            {
                runs.Add(new DataRun(LogicalClusterNumber: -1, clusterCount));
                continue;
            }

            currentLcn = checked(currentLcn + lcnDelta);
            if (currentLcn < 0)
            {
                throw new InvalidDataException($"MFT record {recordNumber} data-run LCN became negative.");
            }

            runs.Add(new DataRun(currentLcn, clusterCount));
        }

        throw new InvalidDataException($"MFT record {recordNumber} data-run list has no terminator.");
    }

    private static long ReadUnsignedVariableLength(ReadOnlySpan<byte> value)
    {
        ulong result = 0;
        for (int i = 0; i < value.Length; i++)
        {
            result |= (ulong)value[i] << (i * 8);
        }

        if (result > long.MaxValue)
        {
            throw new InvalidDataException("Variable-length unsigned integer exceeds Int64.MaxValue.");
        }

        return (long)result;
    }

    private static long ReadSignedVariableLength(ReadOnlySpan<byte> value)
    {
        if (value.Length == 0)
        {
            return 0;
        }

        long result = 0;
        for (int i = 0; i < value.Length; i++)
        {
            result |= (long)value[i] << (i * 8);
        }

        int shift = (8 - value.Length) * 8;
        return (result << shift) >> shift;
    }

    private static ushort ReadUInt16(Span<byte> data, int offset)
    {
        return BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(offset, 2));
    }

    private static ushort ReadUInt16(ReadOnlySpan<byte> data, int offset)
    {
        return BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(offset, 2));
    }

    private static uint ReadUInt32(Span<byte> data, int offset)
    {
        return BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(offset, 4));
    }

    private static uint ReadUInt32(ReadOnlySpan<byte> data, int offset)
    {
        return BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(offset, 4));
    }

    private static ulong ReadUInt64(Span<byte> data, int offset)
    {
        return BinaryPrimitives.ReadUInt64LittleEndian(data.Slice(offset, 8));
    }

    private static ulong ReadUInt64(ReadOnlySpan<byte> data, int offset)
    {
        return BinaryPrimitives.ReadUInt64LittleEndian(data.Slice(offset, 8));
    }

    private static long ReadInt64(Span<byte> data, int offset)
    {
        return BinaryPrimitives.ReadInt64LittleEndian(data.Slice(offset, 8));
    }

    private static string FormatSignature(uint signature)
    {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(bytes, signature);
        return Encoding.ASCII.GetString(bytes);
    }
}
