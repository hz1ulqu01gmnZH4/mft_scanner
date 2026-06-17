using System.IO.Compression;
using System.Text;

namespace MftScanner;

internal static class MftDiagnosticDumper
{
    public static void Write(FileStream volumeStream, string outputZipPath)
    {
        ArgumentNullException.ThrowIfNull(volumeStream);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputZipPath);

        var manifest = new StringBuilder();
        manifest.AppendLine("MFT diagnostic dump");
        manifest.AppendLine("This ZIP contains NTFS boot metadata, $MFT record 0, and $MFT extension records only.");
        manifest.AppendLine("It should not contain ordinary user-file MFT records unless the volume metadata is unexpected.");
        manifest.AppendLine();

        var bootSectorBytes = new byte[512];
        ReadAt(volumeStream, 0, bootSectorBytes);
        NtfsBootSector bootSector = NtfsBootSector.Parse(bootSectorBytes);

        var mftRecordBytes = new byte[bootSector.FileRecordSize];
        ReadAt(volumeStream, bootSector.MftStartOffset, mftRecordBytes);
        MftRecord mftRecord = MftRecordParser.Parse(0, mftRecordBytes, bootSector.BytesPerSector);

        List<AttributeListEntry> attributeListEntries = ReadAttributeListEntriesForDump(
            volumeStream,
            bootSector,
            mftRecord,
            manifest);

        using var outputStream = new FileStream(outputZipPath, FileMode.Create, FileAccess.ReadWrite, FileShare.None);
        using var archive = new ZipArchive(outputStream, ZipArchiveMode.Create);

        AddBytes(archive, "boot-sector.bin", bootSectorBytes);
        AddBytes(archive, "mft-record-0.bin", mftRecordBytes);

        AppendBootSector(manifest, bootSector);
        AppendRecordSummary(manifest, "$MFT record 0", mftRecord);

        DumpAttributeListValues(volumeStream, bootSector, mftRecord, archive, manifest);
        DumpMftExtensionRecords(volumeStream, bootSector, mftRecord, attributeListEntries, archive, manifest);

        AddText(archive, "manifest.txt", manifest.ToString());
    }

    private static List<AttributeListEntry> ReadAttributeListEntriesForDump(
        FileStream volumeStream,
        NtfsBootSector bootSector,
        MftRecord mftRecord,
        StringBuilder manifest)
    {
        var entries = new List<AttributeListEntry>();
        foreach ((AttributeListAttribute attributeList, int index) in mftRecord.AttributeListAttributes.Select(static (value, index) => (value, index)))
        {
            if (attributeList.Entries.Count > 0)
            {
                entries.AddRange(attributeList.Entries);
                continue;
            }

            try
            {
                byte[] value = ReadAttributeBytesFromRuns(
                    volumeStream,
                    bootSector,
                    attributeList.Runs,
                    attributeList.LogicalSize,
                    $"$MFT record 0 $ATTRIBUTE_LIST #{index}");
                entries.AddRange(MftRecordParser.ParseAttributeListEntries(0, value));
            }
            catch (InvalidDataException ex)
            {
                manifest.AppendLine($"Could not parse non-resident $ATTRIBUTE_LIST #{index}: {ex.Message}");
            }
            catch (IOException ex)
            {
                manifest.AppendLine($"Could not read non-resident $ATTRIBUTE_LIST #{index}: {ex.Message}");
            }
            catch (ArgumentException ex)
            {
                manifest.AppendLine($"Could not process non-resident $ATTRIBUTE_LIST #{index}: {ex.Message}");
            }
            catch (OverflowException ex)
            {
                manifest.AppendLine($"Could not process non-resident $ATTRIBUTE_LIST #{index}: {ex.Message}");
            }
        }

        return entries
            .OrderBy(static entry => entry.AttributeType)
            .ThenBy(static entry => entry.Name, StringComparer.Ordinal)
            .ThenBy(static entry => entry.LowestVcn)
            .ToList();
    }

    private static void DumpAttributeListValues(
        FileStream volumeStream,
        NtfsBootSector bootSector,
        MftRecord mftRecord,
        ZipArchive archive,
        StringBuilder manifest)
    {
        foreach ((AttributeListAttribute attributeList, int index) in mftRecord.AttributeListAttributes.Select(static (value, index) => (value, index)))
        {
            if (attributeList.Entries.Count > 0)
            {
                continue;
            }

            try
            {
                byte[] value = ReadAttributeBytesFromRuns(
                    volumeStream,
                    bootSector,
                    attributeList.Runs,
                    attributeList.LogicalSize,
                    $"$MFT record 0 $ATTRIBUTE_LIST #{index}");
                AddBytes(archive, $"attribute-list-{index}.bin", value);
            }
            catch (InvalidDataException ex)
            {
                manifest.AppendLine($"Could not dump non-resident $ATTRIBUTE_LIST #{index}: {ex.Message}");
            }
            catch (IOException ex)
            {
                manifest.AppendLine($"Could not dump non-resident $ATTRIBUTE_LIST #{index}: {ex.Message}");
            }
            catch (ArgumentException ex)
            {
                manifest.AppendLine($"Could not dump non-resident $ATTRIBUTE_LIST #{index}: {ex.Message}");
            }
            catch (OverflowException ex)
            {
                manifest.AppendLine($"Could not dump non-resident $ATTRIBUTE_LIST #{index}: {ex.Message}");
            }
        }
    }

    private static void DumpMftExtensionRecords(
        FileStream volumeStream,
        NtfsBootSector bootSector,
        MftRecord mftRecord,
        IReadOnlyList<AttributeListEntry> attributeListEntries,
        ZipArchive archive,
        StringBuilder manifest)
    {
        var seenSegments = new HashSet<ulong>();
        List<ulong> extensionSegments = attributeListEntries
            .Where(static entry => entry.AttributeType == NtfsConstants.Data && entry.Name is null)
            .OrderBy(static entry => entry.LowestVcn)
            .Select(static entry => entry.SegmentRecordNumber)
            .Where(static segmentRecordNumber => segmentRecordNumber != 0)
            .Where(segmentRecordNumber => seenSegments.Add(segmentRecordNumber))
            .ToList();

        if (extensionSegments.Count == 0)
        {
            manifest.AppendLine("No $MFT unnamed $DATA extension records were found in $ATTRIBUTE_LIST.");
            manifest.AppendLine();
            return;
        }

        List<DataRun> baseRuns = BuildBaseMftRunsForDump(mftRecord);
        foreach (ulong segmentRecordNumber in extensionSegments)
        {
            var recordBytes = new byte[bootSector.FileRecordSize];
            try
            {
                ReadBytesFromRuns(
                    volumeStream,
                    baseRuns,
                    bootSector.BytesPerCluster,
                    checked((long)segmentRecordNumber * bootSector.FileRecordSize),
                    recordBytes,
                    "$MFT base run map");
                AddBytes(archive, $"mft-extension-record-{segmentRecordNumber}.bin", recordBytes);

                MftRecord extensionRecord = MftRecordParser.Parse(
                    checked((long)segmentRecordNumber),
                    recordBytes,
                    bootSector.BytesPerSector);
                AppendRecordSummary(manifest, $"$MFT extension record {segmentRecordNumber}", extensionRecord);
            }
            catch (InvalidDataException ex)
            {
                manifest.AppendLine($"Could not dump $MFT extension record {segmentRecordNumber}: {ex.Message}");
            }
            catch (IOException ex)
            {
                manifest.AppendLine($"Could not dump $MFT extension record {segmentRecordNumber}: {ex.Message}");
            }
            catch (ArgumentException ex)
            {
                manifest.AppendLine($"Could not dump $MFT extension record {segmentRecordNumber}: {ex.Message}");
            }
            catch (OverflowException ex)
            {
                manifest.AppendLine($"Could not dump $MFT extension record {segmentRecordNumber}: {ex.Message}");
            }
        }
    }

    private static List<DataRun> BuildBaseMftRunsForDump(MftRecord mftRecord)
    {
        var runs = new List<DataRun>();
        foreach (DataAttribute dataAttribute in mftRecord.DataAttributes
            .Where(static attr => attr.Name is null)
            .OrderBy(static attr => attr.LowestVcn))
        {
            if (dataAttribute.Runs.Count == 0)
            {
                throw new InvalidDataException("$MFT record 0 unnamed $DATA has no run list.");
            }

            runs.AddRange(dataAttribute.Runs);
        }

        if (runs.Count == 0)
        {
            throw new InvalidDataException("$MFT record 0 has no unnamed $DATA runs.");
        }

        return runs;
    }

    private static void AppendBootSector(StringBuilder manifest, NtfsBootSector bootSector)
    {
        manifest.AppendLine("Boot sector:");
        manifest.AppendLine($"  BytesPerSector: {bootSector.BytesPerSector}");
        manifest.AppendLine($"  SectorsPerCluster: {bootSector.SectorsPerCluster}");
        manifest.AppendLine($"  BytesPerCluster: {bootSector.BytesPerCluster}");
        manifest.AppendLine($"  FileRecordSize: {bootSector.FileRecordSize}");
        manifest.AppendLine($"  MftLogicalClusterNumber: {bootSector.MftLogicalClusterNumber}");
        manifest.AppendLine($"  MftStartOffset: {bootSector.MftStartOffset}");
        manifest.AppendLine();
    }

    private static void AppendRecordSummary(StringBuilder manifest, string title, MftRecord record)
    {
        manifest.AppendLine(title + ":");
        manifest.AppendLine($"  RecordNumber: {record.RecordNumber}");
        manifest.AppendLine($"  SequenceNumber: {record.SequenceNumber}");
        manifest.AppendLine($"  InUse: {record.InUse}");
        manifest.AppendLine($"  IsDirectory: {record.IsDirectory}");
        manifest.AppendLine($"  BaseFileReference: {record.BaseFileReference}");
        manifest.AppendLine($"  DataAttributeCount: {record.DataAttributes.Count}");
        foreach (DataAttribute dataAttribute in record.DataAttributes.OrderBy(static attr => attr.LowestVcn))
        {
            manifest.AppendLine(
                $"    $DATA name={FormatName(dataAttribute.Name)} lowestVcn={dataAttribute.LowestVcn} highestVcn={FormatVcn(dataAttribute.HighestVcn)} logicalSize={dataAttribute.LogicalSize} initializedSize={dataAttribute.InitializedSize} runs={dataAttribute.Runs.Count}");
            foreach (DataRun run in dataAttribute.Runs)
            {
                manifest.AppendLine($"      LCN={run.LogicalClusterNumber} clusters={run.ClusterCount}");
            }
        }

        manifest.AppendLine($"  AttributeListAttributeCount: {record.AttributeListAttributes.Count}");
        foreach ((AttributeListAttribute attributeList, int index) in record.AttributeListAttributes.Select(static (value, index) => (value, index)))
        {
            manifest.AppendLine(
                $"    $ATTRIBUTE_LIST #{index} logicalSize={attributeList.LogicalSize} residentEntries={attributeList.Entries.Count} runs={attributeList.Runs.Count}");
            foreach (AttributeListEntry entry in attributeList.Entries)
            {
                AppendAttributeListEntry(manifest, entry);
            }
        }

        manifest.AppendLine();
    }

    private static void AppendAttributeListEntry(StringBuilder manifest, AttributeListEntry entry)
    {
        manifest.AppendLine(
            $"      type=0x{entry.AttributeType:X} name={FormatName(entry.Name)} lowestVcn={entry.LowestVcn} segmentRecord={entry.SegmentRecordNumber} attributeId={entry.AttributeId}");
    }

    private static string FormatName(string? name)
    {
        return name is null ? "<unnamed>" : '"' + name + '"';
    }

    private static string FormatVcn(ulong? vcn)
    {
        return vcn.HasValue ? vcn.Value.ToString() : "<resident>";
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
            throw new InvalidDataException($"{description} is too large to dump: {logicalSize} bytes.");
        }

        var destination = new byte[checked((int)logicalSize)];
        ReadBytesFromRuns(stream, runs, bootSector.BytesPerCluster, 0, destination, description);
        return destination;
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
                throw new InvalidDataException($"{description} contains a sparse data run.");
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

    private static void ReadAt(FileStream stream, long offset, Span<byte> destination)
    {
        if (offset < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(offset), "Disk offset cannot be negative.");
        }

        stream.Seek(offset, SeekOrigin.Begin);
        stream.ReadExactly(destination);
    }

    private static void AddBytes(ZipArchive archive, string entryName, ReadOnlySpan<byte> bytes)
    {
        ZipArchiveEntry entry = archive.CreateEntry(entryName, CompressionLevel.Optimal);
        using Stream entryStream = entry.Open();
        entryStream.Write(bytes);
    }

    private static void AddText(ZipArchive archive, string entryName, string text)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(text);
        AddBytes(archive, entryName, bytes);
    }
}
