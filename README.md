# Unreal Crash Analyzer

Find recurring failures in a folder of Unreal Engine crash reports. This offline Python CLI groups reports by stack evidence and error category, then counts platforms, GPU vendors and rendering backends for each group. It prints a compact terminal summary or JSON for comparison across builds.

Python 3.10 or newer is sufficient. The tool uses the standard library. No engine installation, symbol server or network access is needed.

## Try four synthetic reports

Run from the repository root.

```sh
python crash_analyzer.py examples --strict --min-count 2
```

Expected output

```text
Reports 4  Signatures 3  Duplicates 0  Skipped 0
platform Windows=3, Linux=1 | gpu_vendor NVIDIA=2, AMD=1, Unknown=1 | rhi D3D12=3, Vulkan=1
    2  a95450fb76c18c13  GPUCrash  device_hung  [portable_hash]
       platform Windows=2 | gpu_vendor AMD=1, NVIDIA=1 | rhi D3D12=2
```

Two reports share a stack fingerprint and a device-hung reason. They came from different GPU vendors but used the same rendering backend. A third report has the same stack and a device-reset reason, which puts it in a separate group. The fourth is a Linux ensure. The threshold hides one-off groups while retaining the totals for all four reports.

## Analyze your own reports

```sh
python crash_analyzer.py "/path/to/Saved/Crashes"
python crash_analyzer.py "/path/to/CrashContext.runtime-xml" --json
python crash_analyzer.py examples --json --min-count 2 > summary.json
```

Give the tool one XML file or a directory. A directory search visits files named `CrashContext.runtime-xml` recursively, ignoring case. An explicit file can have any name. Minidumps and logs are unnecessary.

| Option | Behavior |
| --- | --- |
| `--min-count N` | List signatures seen at least N times. Defaults to 1. |
| `--json` | Write one schema-versioned JSON document to standard output. |
| `--strict` | Also fail when a visited entry was skipped. Useful for checking an export. |

Exit status is 0 when at least one report was accepted, 1 when none were accepted or strict mode found skipped entries, and 2 for invalid arguments. Partially readable input still produces a summary. Skipped entries are counted by cause. Repeated nonempty crash GUIDs count once, using the first valid report in sorted traversal order. Reports without a GUID count separately. A duplicate by itself does not fail strict mode.

## How grouping works

Each group combines the crash type, a fixed error category and one source of stack evidence. The tool uses the first available source in this order.

| Basis | Meaning |
| --- | --- |
| `portable_hash` | Nonzero hexadecimal `PCallStackHash` supplied by the engine. |
| `symbols` | Up to five recognized `Module!Function(...)` names from `CallStack`, excluding addresses, source paths and arguments. |
| `module_offsets` | Up to five portable stack module names and relative offsets. The load address is ignored. |
| `category` | No recognized stack evidence. Treat this as a broad bucket that can contain unrelated failures. |

For D3D failures a known signed decimal, unsigned decimal or hexadecimal `GPUCrash.D3DDeviceRemovedReason` takes precedence over a generic device-removed message. Unknown text becomes a fixed label. Missing or unrecognized hardware is counted under `Unknown`. Vendor detection tries `RHI.GPUVendor`, `RHI.AdapterName`, then `Misc.PrimaryGPUBrand`.

JSON includes `reports`, `duplicates`, `skipped`, total `signatures`, overall `hardware` and ordered `groups`. Each group contains an ID, type, reason, basis, count and its own hardware histograms. Sorted group IDs break ties. Analyze different builds separately, since offsets and engine hashes can change after recompilation. Compare counts against the number of sessions on each hardware configuration before drawing conclusions about reliability.

## Privacy and limits

- Processing stays local. The program writes only to the console. It does not print raw errors, paths, usernames, command lines, stack frames, driver strings, device names or crash GUIDs.
- IDs use the first 16 hexadecimal characters of a deterministic SHA-256 digest. They support correlation across runs. They can collide or be guessed from known inputs. Treat output as pseudonymous. Review rare groups and aggregate counts before sharing. The count threshold does not suppress small cells in hardware histograms.
- Keep real reports outside this repository. Only the fictional inputs under `examples/` belong in version control.
- Use trusted, stationary exports. The reader skips encountered links and Windows reparse points, rejects DTDs and limits each input to 4 MiB, 50,000 elements and 64 levels. It examines the first 32,768 characters of each selected field. A duplicate selected field is ambiguous and the report is skipped.
- This tool reads `FGenericCrashContext` XML with direct `RuntimeProperties` and optional `EngineData` sections. It does not symbolize native addresses or establish root cause.

## Tests

```sh
python -m unittest discover -s tests -v
```

The regression suite uses synthetic XML, including malformed files, duplicate IDs, signed device codes, unknown hardware, UTF-16 input and privacy checks.

[MIT license](LICENSE)
