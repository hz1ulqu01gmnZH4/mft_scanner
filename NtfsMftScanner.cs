namespace MftScanner;

internal sealed class NtfsMftScanner(NtfsVolume volume)
{
    public ScanResult Scan(CommandLineOptions options)
    {
        long availableRecordCount = volume.MftInitializedSize / volume.FileRecordSize;
        long recordCount = options.MaxRecords.HasValue
            ? Math.Min(availableRecordCount, options.MaxRecords.Value)
            : availableRecordCount;

        var records = new Dictionary<ulong, MftRecord>();
        var extensionRecordsByBase = new Dictionary<ulong, List<MftRecord>>();
        var recordBytes = new byte[volume.FileRecordSize];
        long badRecordCount = 0;
        long emptyRecordCount = 0;

        for (long recordNumber = 0; recordNumber < recordCount; recordNumber++)
        {
            try
            {
                volume.ReadMftRecord(recordNumber, recordBytes);

                if (!MftRecordParser.HasFileSignature(recordBytes, out string signature))
                {
                    emptyRecordCount++;
                    if (options.Verbose)
                    {
                        Console.Error.WriteLine(
                            $"Skipping MFT record {recordNumber}: unused slot (signature '{signature}', not 'FILE').");
                    }

                    continue;
                }

                MftRecord record = MftRecordParser.Parse(recordNumber, recordBytes, volume.BytesPerSector);

                if (!record.InUse)
                {
                    continue;
                }

                if (record.IsExtensionRecord)
                {
                    ulong baseRecordNumber = record.BaseFileReference & NtfsConstants.FileReferenceNumberMask;
                    if (!extensionRecordsByBase.TryGetValue(baseRecordNumber, out List<MftRecord>? extensions))
                    {
                        extensions = [];
                        extensionRecordsByBase.Add(baseRecordNumber, extensions);
                    }

                    extensions.Add(record);
                    continue;
                }

                records.Add((ulong)recordNumber, record);
            }
            catch (InvalidDataException) when (options.SkipBadRecords)
            {
                badRecordCount++;
            }
            catch (EndOfStreamException) when (options.SkipBadRecords)
            {
                badRecordCount++;
            }
            catch (IOException) when (options.SkipBadRecords)
            {
                badRecordCount++;
            }
            catch (InvalidDataException ex)
            {
                throw new InvalidDataException($"Failed while reading MFT record {recordNumber}: {ex.Message}", ex);
            }
            catch (EndOfStreamException ex)
            {
                throw new InvalidDataException($"Failed while reading MFT record {recordNumber}: {ex.Message}", ex);
            }
            catch (IOException ex)
            {
                throw new InvalidDataException($"Failed while reading MFT record {recordNumber}: {ex.Message}", ex);
            }
        }

        var pathBuilder = new PathBuilder(volume.DisplayRoot, records);
        var entries = new List<FileSystemEntry>();
        long unresolvedRecordCount = 0;

        foreach ((ulong recordNumber, MftRecord record) in records.OrderBy(static item => item.Key))
        {
            if (!options.IncludeDirectories && record.IsDirectory)
            {
                continue;
            }

            IReadOnlyList<FileNameAttribute> names = SelectDisplayNames(record);
            if (names.Count == 0)
            {
                continue;
            }

            long size;
            try
            {
                size = ResolveSize(record, extensionRecordsByBase);
            }
            catch (InvalidDataException ex)
            {
                unresolvedRecordCount++;
                if (options.Verbose)
                {
                    Console.Error.WriteLine($"Skipping MFT record {recordNumber}: {ex.Message}");
                }

                continue;
            }

            foreach (FileNameAttribute name in names)
            {
                string path;
                try
                {
                    path = recordNumber == 5
                        ? volume.DisplayRoot
                        : pathBuilder.BuildPath(record, name);
                }
                catch (InvalidDataException ex)
                {
                    unresolvedRecordCount++;
                    if (options.Verbose)
                    {
                        Console.Error.WriteLine(
                            $"Skipping name '{name.Name}' of MFT record {recordNumber}: {ex.Message}");
                    }

                    continue;
                }

                entries.Add(new FileSystemEntry(path, size, record.IsDirectory, recordNumber));
            }
        }

        return new ScanResult(
            entries,
            recordCount,
            badRecordCount,
            unresolvedRecordCount,
            emptyRecordCount);
    }

    private static IReadOnlyList<FileNameAttribute> SelectDisplayNames(MftRecord record)
    {
        List<FileNameAttribute> nonDosNames = record.FileNames
            .Where(static name => name.Namespace != FileNameNamespace.Dos)
            .OrderBy(static name => NamespaceRank(name.Namespace))
            .ThenBy(static name => name.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (nonDosNames.Count > 0)
        {
            return nonDosNames;
        }

        return record.FileNames
            .OrderBy(static name => name.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static int NamespaceRank(FileNameNamespace fileNameNamespace)
    {
        return fileNameNamespace switch
        {
            FileNameNamespace.Win32AndDos => 0,
            FileNameNamespace.Win32 => 1,
            FileNameNamespace.Posix => 2,
            FileNameNamespace.Dos => 3,
            _ => 4
        };
    }

    private static long ResolveSize(
        MftRecord record,
        Dictionary<ulong, List<MftRecord>> extensionRecordsByBase)
    {
        long? dataSize = TryGetUnnamedDataSize(record);
        if (dataSize.HasValue)
        {
            return dataSize.Value;
        }

        if (extensionRecordsByBase.TryGetValue((ulong)record.RecordNumber, out List<MftRecord>? extensions))
        {
            foreach (MftRecord extension in extensions)
            {
                dataSize = TryGetUnnamedDataSize(extension);
                if (dataSize.HasValue)
                {
                    return dataSize.Value;
                }
            }
        }

        if (record.IsDirectory)
        {
            return 0;
        }

        throw new InvalidDataException(
            $"MFT record {record.RecordNumber} is a file but has no resolvable unnamed $DATA size.");
    }

    private static long? TryGetUnnamedDataSize(MftRecord record)
    {
        DataAttribute? unnamedData = record.DataAttributes
            .Where(static attr => attr.Name is null && attr.LowestVcn == 0)
            .OrderByDescending(static attr => attr.LogicalSize)
            .FirstOrDefault();

        return unnamedData?.LogicalSize;
    }

    private sealed class PathBuilder(string displayRoot, Dictionary<ulong, MftRecord> records)
    {
        public string BuildPath(MftRecord record, FileNameAttribute leafName)
        {
            var parts = new Stack<string>();
            var seen = new HashSet<ulong> { (ulong)record.RecordNumber };
            parts.Push(leafName.Name);

            ulong parentRecordNumber = leafName.ParentRecordNumber;
            while (parentRecordNumber != 5)
            {
                if (!seen.Add(parentRecordNumber))
                {
                    throw new InvalidDataException(
                        $"Detected a parent-cycle while building the path for MFT record {record.RecordNumber}.");
                }

                if (!records.TryGetValue(parentRecordNumber, out MftRecord? parent))
                {
                    throw new InvalidDataException(
                        $"Cannot resolve parent MFT record {parentRecordNumber} while building the path for MFT record {record.RecordNumber}.");
                }

                FileNameAttribute? parentName = SelectPrimaryName(parent);
                if (parentName is null || parentName.Name == ".")
                {
                    break;
                }

                parts.Push(parentName.Name);
                parentRecordNumber = parentName.ParentRecordNumber;
            }

            return displayRoot + string.Join('\\', parts);
        }

        private static FileNameAttribute? SelectPrimaryName(MftRecord record)
        {
            return SelectDisplayNames(record).FirstOrDefault();
        }
    }

}

internal sealed record FileSystemEntry(string Path, long Size, bool IsDirectory, ulong MftRecordNumber);

internal sealed record ScanResult(
    IReadOnlyList<FileSystemEntry> Entries,
    long RecordCount,
    long BadRecordCount,
    long UnresolvedRecordCount,
    long EmptyRecordCount);
