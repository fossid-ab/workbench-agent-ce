# gate-pending Specification

## Purpose
Count the files that wait for identification, and say what each one matches. This is the collaboration surface for `services/gates/pending.py`.

## Requirements

### Requirement: Pending-file gate
The command SHALL count pending identification files. With `--fail-on-pending`, a count above zero or an API/network error MUST fail the gate. Without that flag, pending files or a check error MUST keep the gate passing while still reporting the count or error.

#### Scenario: Pending files fail the build
- **WHEN** pending files exist and `--fail-on-pending` is set
- **THEN** the pending gate fails and the overall result is false

#### Scenario: Pending files are informational
- **WHEN** pending files exist and `--fail-on-pending` is absent
- **THEN** the pending gate passes and the summary still shows the count

### Requirement: Pending file findings
With `--fail-on-pending`, the builder SHALL produce one `pending_identification` finding per pending file, located at that file from line 1 unless its top match is a snippet with known lines.

#### Scenario: Pending file
- **WHEN** `src/a.c` is pending and its top match is a full-file match
- **THEN** the results hold a `pending_identification` finding located at `src/a.c` line 1

### Requirement: Pending file risk and link
A pending file MUST be `high` when its top match's file or component license category is `STRONG_COPYLEFT` or `WEAK_COPYLEFT`, and `low` otherwise, including when it has no match or was not looked up. It SHALL link to that file in the audit view on Workbench 2026.1 or later and to the scan's pending list before that.

#### Scenario: Copyleft match
- **WHEN** a pending file's top match is licensed `GPL-2.0-only` (`STRONG_COPYLEFT`)
- **THEN** its finding has risk `high`

#### Scenario: Pending file on 2026.1
- **WHEN** a file is pending and Workbench is 2026.1 or later
- **THEN** its finding links to `<base>/nui/scans/<id>/audit/all?path=<base64 of the path, URL-encoded>`

### Requirement: Bounded top-match lookups
The command SHALL look up the top KB match of at most 100 pending files, at most 8 at a time. Files beyond the limit, and files whose lookup fails, MUST be reported without a top match. The pending files gate entry SHALL record how many files were looked up. A failed lookup MUST NOT fail the command.

#### Scenario: More pending files than the limit
- **WHEN** a scan has 250 pending files
- **THEN** 100 are looked up and 150 are reported without a top match, with risk `low`

### Requirement: Snippet line ranges
When a pending file's top match is `partial`, its finding SHALL be located at the first contiguous block of lines the match covers in the scanned file, and SHALL list every block in its details with the source used. Without known lines it MUST stay at line 1. A `full` match MUST NOT trigger a matched-lines call.

#### Scenario: Snippet in two blocks
- **WHEN** a pending file's top match is partial and covers lines 3 to 4 and line 8 of the scanned file
- **THEN** its finding is located at lines 3 to 4 and lists both blocks

### Requirement: Snippet line sources
Snippet lines MUST come from the match's local highlight blocks read against the file in the working directory, and otherwise from the `local_file` lines of `get_matched_lines`. Lines of the matched component file (`mirror_file`) MUST NOT be used. A file that is missing, outside the working directory, or shorter than a highlight block MUST NOT be used for highlight blocks.

#### Scenario: Only matched component lines known
- **WHEN** the file is not in the working directory and `get_matched_lines` returns an empty `local_file` and a non-empty `mirror_file`
- **THEN** the finding is located at line 1 and records the lines as unavailable

### Requirement: Pending file messages
The gate's summary SHALL be `4 files have matches to review.` A finding's summary SHALL be `This file matches <component>, licensed as <license>.`, or `Part of this file matches ...` for a partial match, with the component's name and version. Without a known match it SHALL be `This file has matches.`

#### Scenario: Snippet
- **WHEN** lines 11 to 104 of a pending file match ply 3.10, licensed as BSD-3-Clause
- **THEN** its summary is `Part of this file matches ply 3.10, licensed as BSD-3-Clause.` and its location gives the lines

#### Scenario: Beyond the lookup limit
- **WHEN** a pending file was not looked up
- **THEN** its summary is `This file has matches.`

#### Scenario: Pending files summary
- **WHEN** two files are pending
- **THEN** the pending files gate's summary is `2 files have matches to review.` and its link is the scan's pending list
