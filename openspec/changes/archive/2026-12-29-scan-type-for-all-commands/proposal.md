## Why

`analyze` lets users choose between a file and a project signature scan with `--signature-scan-type`. `scan`, `blind-scan` and `scan-git` offer the same choice as `--use-projectscan` only. One choice should have one name.

## What Changes

- `scan`, `blind-scan` and `scan-git` accept `--signature-scan-type file|project`. The default stays `file`.
- `--use-projectscan` keeps working on all four commands.
- The requirement moves from `analyze-command` to `scan-execution-workflow`, which all four commands follow.

## Impact

- Specs: `analyze-command`, `scan-execution-workflow`.
- Code: `cli/` only.

## Non-goals

- Removing or deprecating `--use-projectscan`.
- `quick-scan`, which has no Workbench scan to choose a type for.
