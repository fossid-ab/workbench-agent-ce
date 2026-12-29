# Design

## Context

`handlers/analyze.py` collects gaps from `utilities/analyze/coverage.py` and prints them at the end of the run. Matches come from `scans.get_results`, which reads every page. No new client operation is needed.

## User experience

```text
Coverage
  Manifests       4 analyzed, 1 not analyzed
  Source files    212 scanned, 2 folders skipped
  Binaries        5 found, 1 without an open source match
  Packages        212 found, 212 in Workbench, 4 without a license

No open source match: lib/libfoo.so
  A project scan does not match single archives. --signature-scan-type file does.
```

## Decisions

### 1. Binaries are found by content or extension

First bytes (ELF, Mach-O, PE, `ar`) or extension (`.jar`, `.war`, `.ear`, `.aar`, `.whl`, `.nupkg`). Those without a match are listed and are not a gap: the KB holds open source, so a proprietary library has no match by design. The user knows which ones should be there.

### 2. What fails the run

| Fails with `--fail-on-coverage-gap` | Never fails |
|---|---|
| Everything listed as "Not covered", including a build that fell back to its manifests | Skipped folders, and manifests left out by `-e` |
| A package that Workbench did not store | Packages without a license, and binaries without a match |

A license that the KB does not have is a fact about the package, and most projects have some. Failing on it would make the option unusable.

Gaps that are known from the Toolbox report fail the run before Workbench is changed, so a bad KB login does not replace good results. The others fail it after the import, so that the results can be looked at.

## Risks / Trade-offs

- **The project's own build products are listed as binaries** when they are in the tree and not ignored. → Information only.
- **Debian packages with an epoch version can look lost**, because Workbench stores a different version. → Compare without the epoch, or the first `Dockerfile` fails every run.

## Open Questions

- **Is `--no-buildless-fallback` still needed beside `--fail-on-coverage-gap`?** It stops for a failed build only; the new option would stop for every gap.
