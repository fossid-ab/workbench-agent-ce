# Proposal

> **Status: proposed, not implemented.** Blocked on Workbench accepting a snapshot upload and finishing the analysis server-side. Recorded now so the direction is agreed before either side starts.

## Why

`analyze` needs KB credentials on the machine running the agent (Toolbox's credential store or a `fossid.conf` with the KB host and token). That is a second secret to distribute to every CI runner next to the Workbench token, and it is the main setup cost of `analyze` compared with `scan`. Workbench already holds KB credentials. The build machine only has to collect what the build knows; Workbench can finish the analysis.

Measured with FDAR 2.7.10 and no KB host configured (2026-12-01):

| Mode | maven-sample-demo | mate-common (4-module reactor) | Missing without the KB |
|---|---|---|---|
| `--pipeline` | 23 packages, 16 edges | 28 packages, 22 edges | Licenses, homepages, CPEs |
| Static manifest mode | 11 packages, 0 edges | 29 packages, 0 edges | Transitive dependencies, version-range resolution |
| `snapshot generate` | 1 manifest | 4 manifests (direct dependencies by scope, raw content) | Nothing: resolution happens on `snapshot import` |

## What Changes

- **Static (buildless) mode becomes collect-then-finish.** The agent runs `fossid-toolbox da snapshot generate` locally, uploads `manifest-snapshot.json`, and Workbench runs `da snapshot import` with its own KB credentials. FDAR supports both halves today.
- **Pipeline mode runs without KB credentials.** The graph comes from the build tool, so the agent can run Toolbox with no KB host and upload the report; Workbench fills in package metadata on import.
- **KB credentials on the agent become optional.** When present, `analyze` keeps today's behaviour (the report arrives complete). When absent, it uses the paths above instead of failing or importing a report without licenses.

## Capabilities

### Modified Capabilities

- `toolbox-dependency-analysis`: analysis without KB credentials on the agent.

## Non-goals

- Changing the first-party KB scan. It already runs on Workbench (upload) or needs no KB (blind-scan hashing).
- Removing the Workbench token requirement.
- Offline analysis with no Workbench at all.

## Dependencies

- **Workbench:** an API to upload `manifest-snapshot.json` and run `da snapshot import` into a scan; and KB enrichment of packages on DA import (today's import reuses known components and runs CPE lookups, but does not fetch licenses for new ones).
- **FDAR (optional):** a mode that enriches an existing `analyzer-result.json` from the KB, if Workbench prefers running FDAR over enriching in PHP.

## Impact

- `handlers/analyze.py`, `utilities/toolbox_wrapper.py` (snapshot mode, credential detection)
- A new scan-content upload call for snapshots
- User docs: `analyze` prerequisites no longer list KB credentials
