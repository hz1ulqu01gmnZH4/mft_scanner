# MFT Scanner

Small C# console program that lists NTFS files and sizes by reading the volume's
Master File Table directly.

## Build

```powershell
dotnet build -c Release
```

This project currently targets `net10.0` because that is the SDK available in
this workspace. The code uses ordinary .NET and Windows P/Invoke APIs, so you
can retarget the project file to another installed .NET version if needed.

## Run

Run from an elevated Windows terminal:

```powershell
dotnet run -c Release -- C:
```

Or after publishing/building:

```powershell
MftScanner.exe C: > files.tsv
MftScanner.exe C: --csv > files.csv
MftScanner.exe C: --include-dirs
MftScanner.exe C: --dump-mft-debug mft-debug.zip
```

Options:

- `--include-dirs`: include directory records in addition to files.
- `--csv`: write CSV instead of tab-separated output.
- `--skip-bad-records`: skip unreadable or invalid records instead of stopping.
- `--verbose` (`-v`): print one stderr line for every record skipped because its
  size or path could not be resolved (see the note below).
- `--max-records N`: scan only the first `N` MFT records, useful for testing.
- `--dump-mft-debug path.zip`: write a small diagnostic ZIP containing the
  NTFS boot sector, `$MFT` record 0, parsed extent summaries, and `$MFT`
  extension records referenced by `$ATTRIBUTE_LIST`.

## Notes

- The process must run as Administrator because it opens `\\.\C:` directly.
- The target volume must be NTFS.
- File sizes come from the unnamed `$DATA` attribute. Some records legitimately
  have no unnamed `$DATA` (NTFS metadata files such as `$Secure`, or files that
  keep their content only in named alternate streams), and some names reference a
  parent directory that cannot be resolved (orphaned records). Such records are
  skipped rather than substituting a less authoritative size; the scan continues
  and prints a count of how many were skipped. Use `--verbose` to see each one.
- The scanner parses the `$MFT` data runs, so it does not assume the MFT is
  physically contiguous on disk. It also resolves `$MFT` extension records from
  `$ATTRIBUTE_LIST` when the MFT's unnamed `$DATA` attribute is split across
  multiple file records.
- The scanner enumerates records up to `$MFT` initialized size, not logical
  size, because the tail of `$MFT` can contain zero-filled uninitialized records.
