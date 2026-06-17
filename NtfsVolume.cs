namespace MftScanner;

internal sealed class NtfsVolume
{
    private readonly FileStream _stream;

    private NtfsVolume(
        FileStream stream,
        string displayRoot,
        NtfsBootSector bootSector,
        long mftDataSize,
        long mftInitializedSize,
        IReadOnlyList<DataRun> mftRuns)
    {
        _stream = stream;
        DisplayRoot = displayRoot;
        BootSector = bootSector;
        MftDataSize = mftDataSize;
        MftInitializedSize = mftInitializedSize;
        MftRuns = mftRuns;
    }

    public string DisplayRoot { get; }

    public NtfsBootSector BootSector { get; }

    public int BytesPerSector => BootSector.BytesPerSector;

    public int BytesPerCluster => BootSector.BytesPerCluster;

    public int FileRecordSize => BootSector.FileRecordSize;

    public long MftDataSize { get; }

    public long MftInitializedSize { get; }

    public IReadOnlyList<DataRun> MftRuns { get; }

    public static NtfsVolume Open(FileStream stream, string displayRoot)
    {
        ArgumentNullException.ThrowIfNull(stream);

        var bootSectorBytes = new byte[512];
        ReadAt(stream, 0, bootSectorBytes);
        NtfsBootSector bootSector = NtfsBootSector.Parse(bootSectorBytes);

        var mftRecordBytes = new byte[bootSector.FileRecordSize];
        ReadAt(stream, bootSector.MftStartOffset, mftRecordBytes);
        MftRecord mftRecord = MftRecordParser.Parse(0, mftRecordBytes, bootSector.BytesPerSector);

        List<DataAttribute> mftDataAttributes = ResolveMftDataAttributes(stream, bootSector, mftRecord);
        (long mftDataSize, long mftInitializedSize) = ResolveMftDataSizes(mftDataAttributes);
        if (mftInitializedSize % bootSector.FileRecordSize != 0)
        {
            throw new InvalidDataException(
                $"$MFT initialized size {mftInitializedSize} is not aligned to file record size {bootSector.FileRecordSize}.");
        }

        List<DataRun> runs = BuildMftRuns(mftDataAttributes);
        long coveredBytes = CountRunBytes(runs, bootSector.BytesPerCluster);
        if (coveredBytes < mftDataSize)
        {
            throw new InvalidDataException(
                $"Resolved $MFT runs cover {coveredBytes} bytes, but $MFT reports {mftDataSize} logical bytes.");
        }

        return new NtfsVolume(stream, displayRoot, bootSector, mftDataSize, mftInitializedSize, runs);
    }

    public void ReadMftRecord(long recordNumber, byte[] destination)
    {
        ArgumentNullException.ThrowIfNull(destination);
        if (destination.Length != FileRecordSize)
        {
            throw new ArgumentException(
                $"Destination must be exactly one NTFS file record ({FileRecordSize} bytes).",
                nameof(destination));
        }

        long logicalOffset = checked(recordNumber * (long)FileRecordSize);
        ReadMftBytes(logicalOffset, destination);
    }

    private void ReadMftBytes(long logicalOffset, Span<byte> destination)
    {
        if (logicalOffset < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(logicalOffset), "MFT logical offset cannot be negative.");
        }

        ReadBytesFromRuns(
            _stream,
            MftRuns,
            BytesPerCluster,
            logicalOffset,
            destination,
            "$MFT");
    }

    private static List<DataAttribute> ResolveMftDataAttributes(
        FileStream stream,
        NtfsBootSector bootSector,
        MftRecord mftRecord)
    {
        List<DataAttribute> dataAttributes = mftRecord.DataAttributes
            .Where(static attr => attr.Name is null)
            .OrderBy(static attr => attr.LowestVcn)
            .ToList();

        if (dataAttributes.Count == 0)
        {
            throw new InvalidDataException("$MFT record has no unnamed $DATA attribute.");
        }

        IReadOnlyList<AttributeListEntry> attributeListEntries =
            ReadAttributeListEntries(stream, bootSector, mftRecord);
        if (attributeListEntries.Count == 0)
        {
            return dataAttributes;
        }

        var seenSegments = new HashSet<ulong>();
        List<ulong> dataExtensionSegments = attributeListEntries
            .Where(static entry => entry.AttributeType == NtfsConstants.Data && entry.Name is null)
            .OrderBy(static entry => entry.LowestVcn)
            .Select(static entry => entry.SegmentRecordNumber)
            .Where(static segmentRecordNumber => segmentRecordNumber != 0)
            .Where(segmentRecordNumber => seenSegments.Add(segmentRecordNumber))
            .ToList();

        var extensionRecordBytes = new byte[bootSector.FileRecordSize];
        foreach (ulong segmentRecordNumber in dataExtensionSegments)
        {
            List<DataRun> knownRuns = BuildMftRuns(dataAttributes);
            ReadMftRecordFromRuns(
                stream,
                bootSector,
                knownRuns,
                checked((long)segmentRecordNumber),
                extensionRecordBytes);

            MftRecord extensionRecord = MftRecordParser.Parse(
                checked((long)segmentRecordNumber),
                extensionRecordBytes,
                bootSector.BytesPerSector);

            ulong baseRecordNumber = extensionRecord.BaseFileReference & NtfsConstants.FileReferenceNumberMask;
            if (!extensionRecord.InUse || baseRecordNumber != 0)
            {
                throw new InvalidDataException(
                    $"$MFT attribute list points to record {segmentRecordNumber}, but that record is not an in-use $MFT extension record.");
            }

            List<DataAttribute> extensionDataAttributes = extensionRecord.DataAttributes
                .Where(static attr => attr.Name is null)
                .OrderBy(static attr => attr.LowestVcn)
                .ToList();

            if (extensionDataAttributes.Count == 0)
            {
                throw new InvalidDataException(
                    $"$MFT extension record {segmentRecordNumber} has no unnamed $DATA attributes.");
            }

            dataAttributes.AddRange(extensionDataAttributes);
            dataAttributes = dataAttributes
                .OrderBy(static attr => attr.LowestVcn)
                .ToList();
        }

        return dataAttributes;
    }

    private static IReadOnlyList<AttributeListEntry> ReadAttributeListEntries(
        FileStream stream,
        NtfsBootSector bootSector,
        MftRecord record)
    {
        var entries = new List<AttributeListEntry>();
        foreach (AttributeListAttribute attributeList in record.AttributeListAttributes)
        {
            if (attributeList.Entries.Count > 0)
            {
                entries.AddRange(attributeList.Entries);
                continue;
            }

            if (attributeList.Runs.Count == 0)
            {
                throw new InvalidDataException(
                    $"MFT record {record.RecordNumber} has an empty non-resident $ATTRIBUTE_LIST run list.");
            }

            byte[] attributeListBytes = ReadAttributeBytesFromRuns(
                stream,
                bootSector,
                attributeList.Runs,
                attributeList.LogicalSize,
                $"MFT record {record.RecordNumber} $ATTRIBUTE_LIST");
            entries.AddRange(MftRecordParser.ParseAttributeListEntries(record.RecordNumber, attributeListBytes));
        }

        return entries
            .OrderBy(static entry => entry.AttributeType)
            .ThenBy(static entry => entry.Name, StringComparer.Ordinal)
            .ThenBy(static entry => entry.LowestVcn)
            .ToList();
    }

    private static (long LogicalSize, long InitializedSize) ResolveMftDataSizes(
        IReadOnlyList<DataAttribute> mftDataAttributes)
    {
        DataAttribute? firstExtent = mftDataAttributes
            .Where(static attr => attr.Name is null && attr.LowestVcn == 0)
            .OrderByDescending(static attr => attr.LogicalSize)
            .FirstOrDefault();

        if (firstExtent is null)
        {
            throw new InvalidDataException("$MFT unnamed $DATA does not start at VCN 0.");
        }

        if (firstExtent.LogicalSize <= 0)
        {
            throw new InvalidDataException($"$MFT reports invalid data size {firstExtent.LogicalSize}.");
        }

        if (firstExtent.InitializedSize <= 0)
        {
            throw new InvalidDataException($"$MFT reports invalid initialized size {firstExtent.InitializedSize}.");
        }

        return (firstExtent.LogicalSize, firstExtent.InitializedSize);
    }

    private static List<DataRun> BuildMftRuns(IReadOnlyList<DataAttribute> mftDataAttributes)
    {
        var runs = new List<DataRun>();
        ulong expectedVcn = 0;

        foreach (DataAttribute attribute in mftDataAttributes
            .Where(static attr => attr.Name is null)
            .OrderBy(static attr => attr.LowestVcn))
        {
            if (attribute.LowestVcn != expectedVcn)
            {
                throw new InvalidDataException(
                    $"$MFT unnamed $DATA has a VCN gap: expected {expectedVcn}, found {attribute.LowestVcn}.");
            }

            if (!attribute.HighestVcn.HasValue)
            {
                throw new InvalidDataException("$MFT unnamed $DATA is resident, which is unsupported.");
            }

            ulong highestVcn = attribute.HighestVcn.Value;
            if (highestVcn < attribute.LowestVcn)
            {
                throw new InvalidDataException(
                    $"$MFT unnamed $DATA extent has highest VCN {highestVcn} before lowest VCN {attribute.LowestVcn}.");
            }

            ulong expectedClusterCount = checked(highestVcn - attribute.LowestVcn + 1);
            ulong actualClusterCount = CountRunClusters(attribute.Runs);
            if (actualClusterCount != expectedClusterCount)
            {
                throw new InvalidDataException(
                    $"$MFT unnamed $DATA extent {attribute.LowestVcn}-{highestVcn} has {actualClusterCount} clusters in its run list, expected {expectedClusterCount}.");
            }

            runs.AddRange(attribute.Runs);
            expectedVcn = checked(highestVcn + 1);
        }

        if (runs.Count == 0)
        {
            throw new InvalidDataException("$MFT unnamed $DATA has no data runs.");
        }

        return runs;
    }

    private static void ReadMftRecordFromRuns(
        FileStream stream,
        NtfsBootSector bootSector,
        IReadOnlyList<DataRun> mftRuns,
        long recordNumber,
        Span<byte> destination)
    {
        if (destination.Length != bootSector.FileRecordSize)
        {
            throw new ArgumentException(
                $"Destination must be exactly one NTFS file record ({bootSector.FileRecordSize} bytes).",
                nameof(destination));
        }

        long logicalOffset = checked(recordNumber * (long)bootSector.FileRecordSize);
        ReadBytesFromRuns(stream, mftRuns, bootSector.BytesPerCluster, logicalOffset, destination, "$MFT bootstrap run map");
    }

    private static byte[] ReadAttributeBytesFromRuns(
        FileStream stream,
        NtfsBootSector bootSector,
        IReadOnlyList<DataRun> runs,
        long logicalSize,
        string description)
    {
        if (logicalSize < 0)
        {
            throw new InvalidDataException($"{description} has a negative logical size.");
        }

        if (logicalSize > int.MaxValue)
        {
            throw new InvalidDataException($"{description} is too large to buffer: {logicalSize} bytes.");
        }

        var value = new byte[checked((int)logicalSize)];
        ReadBytesFromRuns(stream, runs, bootSector.BytesPerCluster, 0, value, description);
        return value;
    }

    private static void ReadBytesFromRuns(
        FileStream stream,
        IReadOnlyList<DataRun> runs,
        int bytesPerCluster,
        long logicalOffset,
        Span<byte> destination,
        string description)
    {
        if (logicalOffset < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(logicalOffset), "Logical offset cannot be negative.");
        }

        long offsetInAttribute = logicalOffset;
        int destinationOffset = 0;
        int remaining = destination.Length;

        foreach (DataRun run in runs)
        {
            long runBytes = checked(run.ClusterCount * (long)bytesPerCluster);
            if (offsetInAttribute >= runBytes)
            {
                offsetInAttribute -= runBytes;
                continue;
            }

            if (run.LogicalClusterNumber < 0)
            {
                throw new InvalidDataException($"{description} contains a sparse data run, which is unsupported here.");
            }

            int bytesFromRun = checked((int)Math.Min(runBytes - offsetInAttribute, remaining));
            long physicalOffset = checked((run.LogicalClusterNumber * (long)bytesPerCluster) + offsetInAttribute);
            ReadAt(stream, physicalOffset, destination.Slice(destinationOffset, bytesFromRun));

            remaining -= bytesFromRun;
            destinationOffset += bytesFromRun;
            offsetInAttribute = 0;

            if (remaining == 0)
            {
                return;
            }
        }

        throw new InvalidDataException(
            $"{description} data runs do not cover requested logical offset {logicalOffset} for {destination.Length} bytes.");
    }

    private static ulong CountRunClusters(IReadOnlyList<DataRun> runs)
    {
        ulong clusters = 0;
        foreach (DataRun run in runs)
        {
            if (run.ClusterCount <= 0)
            {
                throw new InvalidDataException($"Invalid non-positive run length {run.ClusterCount}.");
            }

            clusters = checked(clusters + (ulong)run.ClusterCount);
        }

        return clusters;
    }

    private static long CountRunBytes(IReadOnlyList<DataRun> runs, int bytesPerCluster)
    {
        long bytes = 0;
        foreach (DataRun run in runs)
        {
            bytes = checked(bytes + checked(run.ClusterCount * (long)bytesPerCluster));
        }

        return bytes;
    }

    private static void ReadAt(FileStream stream, long offset, Span<byte> destination)
    {
        if (offset < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(offset), "Disk offset cannot be negative.");
        }

        stream.Seek(offset, SeekOrigin.Begin);
        stream.ReadExactly(destination);
    }
}
