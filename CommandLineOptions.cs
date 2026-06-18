namespace MftScanner;

internal sealed class UsageException(string message) : Exception(message);

internal sealed class CommandLineOptions
{
    public required string VolumeArgument { get; init; }

    public required string VolumePath { get; init; }

    public required string DisplayRoot { get; init; }

    public bool IncludeDirectories { get; init; }

    public bool Csv { get; init; }

    public bool SkipBadRecords { get; init; }

    public bool Verbose { get; init; }

    public long? MaxRecords { get; init; }

    public string? DumpMftDebugPath { get; init; }

    public static CommandLineOptions Parse(string[] args)
    {
        string? volume = null;
        bool includeDirectories = false;
        bool csv = false;
        bool skipBadRecords = false;
        bool verbose = false;
        long? maxRecords = null;
        string? dumpMftDebugPath = null;

        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            switch (arg)
            {
                case "--include-dirs":
                    includeDirectories = true;
                    break;
                case "--csv":
                    csv = true;
                    break;
                case "--skip-bad-records":
                    skipBadRecords = true;
                    break;
                case "--verbose":
                case "-v":
                    verbose = true;
                    break;
                case "--max-records":
                    if (++i >= args.Length)
                    {
                        throw new UsageException("--max-records requires a positive integer.");
                    }

                    if (!long.TryParse(args[i], out long parsedMaxRecords) || parsedMaxRecords <= 0)
                    {
                        throw new UsageException("--max-records requires a positive integer.");
                    }

                    maxRecords = parsedMaxRecords;
                    break;
                case "--dump-mft-debug":
                    if (++i >= args.Length)
                    {
                        throw new UsageException("--dump-mft-debug requires an output .zip path.");
                    }

                    if (string.IsNullOrWhiteSpace(args[i]))
                    {
                        throw new UsageException("--dump-mft-debug requires an output .zip path.");
                    }

                    dumpMftDebugPath = args[i];
                    break;
                default:
                    if (arg.StartsWith("--", StringComparison.Ordinal))
                    {
                        throw new UsageException($"Unknown option: {arg}");
                    }

                    if (volume is not null)
                    {
                        throw new UsageException("Only one drive or volume can be scanned at a time.");
                    }

                    volume = arg;
                    break;
            }
        }

        if (string.IsNullOrWhiteSpace(volume))
        {
            throw new UsageException("Missing drive or volume argument.");
        }

        (string volumePath, string displayRoot) = NormalizeVolume(volume);
        return new CommandLineOptions
        {
            VolumeArgument = volume,
            VolumePath = volumePath,
            DisplayRoot = displayRoot,
            IncludeDirectories = includeDirectories,
            Csv = csv,
            SkipBadRecords = skipBadRecords,
            Verbose = verbose,
            MaxRecords = maxRecords,
            DumpMftDebugPath = dumpMftDebugPath
        };
    }

    public static void PrintUsage(TextWriter writer)
    {
        writer.WriteLine("Usage:");
        writer.WriteLine("  MftScanner <drive-or-volume> [--include-dirs] [--csv] [--skip-bad-records] [--verbose] [--max-records N]");
        writer.WriteLine("  MftScanner <drive-or-volume> --dump-mft-debug <output.zip>");
        writer.WriteLine();
        writer.WriteLine("Examples:");
        writer.WriteLine("  MftScanner C:");
        writer.WriteLine("  MftScanner \\\\.\\C: --csv > files.csv");
        writer.WriteLine("  MftScanner C: --include-dirs --skip-bad-records");
        writer.WriteLine("  MftScanner C: --verbose > files.tsv");
        writer.WriteLine("  MftScanner C: --dump-mft-debug mft-debug.zip");
        writer.WriteLine();
        writer.WriteLine("Notes:");
        writer.WriteLine("  Run from an elevated Windows terminal. The target volume must be NTFS.");
        writer.WriteLine("  Output is tab-separated by default: Size, Type, MFT record, Path.");
    }

    private static (string VolumePath, string DisplayRoot) NormalizeVolume(string input)
    {
        string trimmed = input.Trim();

        if (trimmed.Length == 1 && char.IsAsciiLetter(trimmed[0]))
        {
            trimmed += ":";
        }

        if (trimmed.Length >= 3 &&
            char.IsAsciiLetter(trimmed[0]) &&
            trimmed[1] == ':' &&
            (trimmed[2] == '\\' || trimmed[2] == '/'))
        {
            trimmed = trimmed[..2];
        }

        if (trimmed.Length == 2 && char.IsAsciiLetter(trimmed[0]) && trimmed[1] == ':')
        {
            char drive = char.ToUpperInvariant(trimmed[0]);
            return ("\\\\.\\" + drive + ":", drive + @":\");
        }

        if (trimmed.StartsWith(@"\\.\", StringComparison.Ordinal) ||
            trimmed.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            string rawVolume = trimmed.TrimEnd('\\');
            string? driveDisplayRoot = TryGetDriveDisplayRoot(rawVolume);
            string displayRoot = driveDisplayRoot is not null ? driveDisplayRoot : rawVolume + @"\";
            return (rawVolume, displayRoot);
        }

        throw new UsageException(
            "Volume must be a drive letter such as C: or a raw volume path such as \\\\.\\C:.");
    }

    private static string? TryGetDriveDisplayRoot(string rawVolume)
    {
        if (rawVolume.Length == 6 &&
            rawVolume.StartsWith(@"\\.\", StringComparison.Ordinal) &&
            char.IsAsciiLetter(rawVolume[4]) &&
            rawVolume[5] == ':')
        {
            return char.ToUpperInvariant(rawVolume[4]) + @":\";
        }

        return null;
    }
}
