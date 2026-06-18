using System.Text;
using System.ComponentModel;

namespace MftScanner;

internal static class Program
{
    private static int Main(string[] args)
    {
        try
        {
            if (args.Length == 0 || args.Any(static arg => arg is "-h" or "--help"))
            {
                CommandLineOptions.PrintUsage(Console.Out);
                return args.Length == 0 ? 2 : 0;
            }

            Console.OutputEncoding = Encoding.UTF8;

            CommandLineOptions options = CommandLineOptions.Parse(args);
            if (!OperatingSystem.IsWindows())
            {
                throw new PlatformNotSupportedException(
                    "Raw NTFS volume access requires Windows. Build here is OK, but run the scanner from an elevated Windows terminal.");
            }

            using FileStream volumeStream = NativeVolume.OpenRead(options.VolumePath);
            if (options.DumpMftDebugPath is not null)
            {
                MftDiagnosticDumper.Write(volumeStream, options.DumpMftDebugPath);
                Console.Error.WriteLine($"Wrote MFT diagnostic dump to {options.DumpMftDebugPath}");
                return 0;
            }

            NtfsVolume volume = NtfsVolume.Open(volumeStream, options.DisplayRoot);
            var scanner = new NtfsMftScanner(volume);
            ScanResult result = scanner.Scan(options);

            OutputWriter.Write(Console.Out, result.Entries, options);

            if (result.BadRecordCount > 0)
            {
                Console.Error.WriteLine(
                    $"Warning: skipped {result.BadRecordCount:N0} invalid MFT records because --skip-bad-records was set.");
            }

            if (result.UnresolvedRecordCount > 0)
            {
                Console.Error.WriteLine(
                    $"Warning: skipped {result.UnresolvedRecordCount:N0} records with no resolvable size or path" +
                    (options.Verbose ? "." : " (run with --verbose to see each one)."));
            }

            if (options.Verbose && result.EmptyRecordCount > 0)
            {
                Console.Error.WriteLine(
                    $"Note: {result.EmptyRecordCount:N0} MFT records were unused slots (no 'FILE' signature).");
            }

            Console.Error.WriteLine(
                $"Scanned {result.RecordCount:N0} MFT records and emitted {result.Entries.Count:N0} paths.");
            return 0;
        }
        catch (UsageException ex)
        {
            Console.Error.WriteLine(ex.Message);
            Console.Error.WriteLine();
            CommandLineOptions.PrintUsage(Console.Error);
            return 2;
        }
        catch (PlatformNotSupportedException ex)
        {
            return ReportFailure(ex);
        }
        catch (Win32Exception ex)
        {
            return ReportFailure(ex);
        }
        catch (UnauthorizedAccessException ex)
        {
            return ReportFailure(ex);
        }
        catch (IOException ex)
        {
            return ReportFailure(ex);
        }
        catch (InvalidDataException ex)
        {
            return ReportFailure(ex);
        }
        catch (ArgumentException ex)
        {
            return ReportFailure(ex);
        }
        catch (OverflowException ex)
        {
            return ReportFailure(ex);
        }
    }

    private static int ReportFailure(Exception ex)
    {
        Console.Error.WriteLine("MFT scan failed:");
        Console.Error.WriteLine(ex.Message);
        return 1;
    }
}
