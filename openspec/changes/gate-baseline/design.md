# Design

## Context

See proposal.md, the specs of the four gates, and `gate-results`. A comparison of small scans with known differences was made on a test Workbench. Its results are below as "tested".

## Decisions

### 1. Compare scans, not files in git

A list of changed files says where a problem is, not whether it is new.

| Case | Changed files | Baseline scan |
|---|---|---|
| Old vulnerable dependency in a manifest that the change edits | New | Known |
| New dependency whose manifest is not known | Outside the change | New |
| New CVE for an old dependency | New when its manifest was edited | Known |

It also needs no git history, and nothing for each CI system.

### 2. What makes a problem known

| Gate | Same problem when |
|---|---|
| Pending files | Same path, pending in the baseline, and the same top match: component, version and matched file |
| Policy warnings, files | Same path and the same rule |
| Policy warnings, dependencies | Same dependency name and the same rule |
| Vulnerabilities | Same component name and CVE |
| Approvals | Same component name and version |

- **Not the match's share of the file.** Tested: a comment added to a file changed it from 100% to 98.39%.
- **Not the version, for vulnerabilities.** Tested: an upgrade that fixed two CVEs and kept six made those six look new. By name none was new.
- **The version, for approvals**, because an approval is for one version.
- **VEX in the baseline does not matter.** A CVE it suppresses is still known there.
- **The ids of findings cannot be used.** Those of grouped findings change with the group.

### 3. Identified files

A file that is identified in the baseline is not pending there, so it looks new when the scan has it pending. Tested: of five pending files all were new, and with the baseline's identifications reused only the new file and the edited one were. Reuse also covered a file that had moved. So the documentation has to pair `--baseline-scan` with `--reuse-scan-ids`.

An identified file whose content changed is pending again, and counts as new.

### 4. Fail towards checking everything

A baseline that is missing, unfinished, failed or could not be read leaves nothing known: the gate covers the whole scan and the command warns. A gate of the scan itself that could not be read still fails, as today.

### 5. Cost

The baseline needs the gates' reads for a second scan, the lists of policy warnings instead of their count, and top matches for files pending in both. The limit of 100 top matches applies: a file beyond it is compared by path only.

## Open Questions

1. Should the command warn when a new pending file is identified in the baseline, which means that identifications were not reused?
2. Is a file with an unknown top match on either side known by its path alone, or new?
3. Should policy warnings compare names of dependencies only, or names and versions?

## Risks / Trade-offs

- [A dependency missing from the baseline scan] → its old problems look new. Scanning it again restores it.
- [A dependency missing from the scan] → its problems are not seen, with or without a baseline.
- [An outdated baseline] → problems merged since then look new. The default branch needs a scan after each merge.
