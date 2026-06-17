using System.Globalization;

namespace MftScanner;

internal static class OutputWriter
{
    public static void Write(TextWriter writer, IReadOnlyList<FileSystemEntry> entries, CommandLineOptions options)
    {
        if (options.Csv)
        {
            WriteCsv(writer, entries);
            return;
        }

        WriteTabSeparated(writer, entries);
    }

    private static void WriteTabSeparated(TextWriter writer, IReadOnlyList<FileSystemEntry> entries)
    {
        writer.WriteLine("Size\tType\tMFTRecord\tPath");
        foreach (FileSystemEntry entry in entries.OrderBy(static entry => entry.Path, StringComparer.OrdinalIgnoreCase))
        {
            writer.Write(entry.Size.ToString(CultureInfo.InvariantCulture));
            writer.Write('\t');
            writer.Write(entry.IsDirectory ? "Directory" : "File");
            writer.Write('\t');
            writer.Write(entry.MftRecordNumber.ToString(CultureInfo.InvariantCulture));
            writer.Write('\t');
            writer.WriteLine(entry.Path);
        }
    }

    private static void WriteCsv(TextWriter writer, IReadOnlyList<FileSystemEntry> entries)
    {
        writer.WriteLine("Size,Type,MFTRecord,Path");
        foreach (FileSystemEntry entry in entries.OrderBy(static entry => entry.Path, StringComparer.OrdinalIgnoreCase))
        {
            writer.Write(entry.Size.ToString(CultureInfo.InvariantCulture));
            writer.Write(',');
            writer.Write(entry.IsDirectory ? "Directory" : "File");
            writer.Write(',');
            writer.Write(entry.MftRecordNumber.ToString(CultureInfo.InvariantCulture));
            writer.Write(',');
            writer.WriteLine(EscapeCsv(entry.Path));
        }
    }

    private static string EscapeCsv(string value)
    {
        if (!value.Contains('"') && !value.Contains(',') && !value.Contains('\n') && !value.Contains('\r'))
        {
            return value;
        }

        return "\"" + value.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
    }
}
