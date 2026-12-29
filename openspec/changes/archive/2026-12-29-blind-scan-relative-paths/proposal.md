## Why

`blind-scan` stores the full local path of every file in Workbench. That exposes user and folder names, and the same project gets different paths on every machine, so its files do not line up between runs. `scan` and `analyze --blind-scan` already store paths inside the project.

## What Changes

- Paths in hashes that `blind-scan` generates are relative to `--path`, however `--path` is written.
- Existing blind scans get new paths on their next run. Their old entries and identifications stay with the old paths; `--reuse-scan-ids` carries them into a new scan.

## Impact

- Specs: `blind-scan-command`.
- Code: `handlers/blind_scan.py`, `utilities/toolbox_wrapper.py`.

## Non-goals

- Changing `.fossid` files that the user supplies.
- Moving identifications from old to new paths.
