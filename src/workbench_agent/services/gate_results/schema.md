# Gate results JSON (schema version 1)

`workbench-agent evaluate-gates --annotate json` writes what the four gates found as one JSON file, independent of any SCM. Annotators, the agent's own and anyone else's, render it in
an SCM's review UI: GitLab Code Quality, GitHub annotations, and so on.

| File | What it is |
|---|---|
| [`gate-results.schema.json`](gate-results.schema.json) | The contract: JSON Schema, draft 2020-12. In Python: `from workbench_agent.services.gate_results import load_schema` |
| [`gate-results.example.json`](gate-results.example.json) | A complete example, with every kind of finding |
| This file | The field reference, and how to render findings |

Tests check the builder's output and the example against the schema, so all three stay in step
with the code.

## Versioning

- `schema_version` is `"1"`. It changes when a field is removed or changes meaning.
- Within a version, new fields can appear. The schema is strict (`additionalProperties: false`) so
  that the agent's tests catch changes. If you validate in an annotator, do it with the schema of
  the agent version that wrote the file, or ignore unknown fields.
- Fields that are empty strings mean "unknown"; `null` means "not applicable".

## Top level

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | `"1"` | See above |
| `generator` | `{name, version}` | `workbench-agent` and its version |
| `generated_at` | string | UTC time of the run, e.g. `2026-12-14T12:00:00Z` |
| `workbench` | `{url, version}` | Workbench base URL and version; empty when unknown |
| `project`, `scan` | `{name, code, id, url}` | What was checked. `code` is Workbench's internal code; `id` is the numeric id or `null`. `url` is its page in Workbench (the scan's audit view, the project's scan list), empty when unknown: use `scan.url` as the report-level link, e.g. a Bitbucket report `link`, a GitHub check run `details_url` or a Gerrit check result link |
| `gates` | object | One entry per gate, always all four (see below) |
| `overall_passed` | boolean | The command's result: `false` exactly when `evaluate-gates` failed its gates |
| `findings` | array | See below. Sorted blocking first, then by risk, kind, location path and title |
| `rules` | object | The rules the findings use, keyed by `finding.rule_id` (see below). Empty when there are no findings |

### `gates`

Keys: `pending_files`, `policy_warnings`, `vulnerabilities`, `component_approvals`.

| Field | Type | Meaning |
|---|---|---|
| `status` | `ok` \| `failed` \| `not_supported` | `failed`: the read failed, and a `check_error` finding says why. `not_supported`: this Workbench version has no such check (approvals before 2026.3.0) |
| `enabled` | boolean | Whether the gate's `--fail-on-*` option was given |
| `passed` | boolean | |
| `count` | integer | Pending files, policy warnings, counted vulnerabilities (after VEX), or scan components |
| `summary` | string | One sentence, plain text, on what the gate found, from its own reads, such as `5 files have matches to review.` Names no files or components. Empty when the gate found nothing |
| `action` | string | The next step, one sentence, plain text, such as `Review them in Workbench.` Empty when there is nothing to do |
| `risk` | enum | The highest risk of what the gate found, `info` for nothing. Never depends on options |
| `breakdown` | object | What `summary` counts, only those present: policy warnings by source (`files`, `dependencies`), components by highest counted severity, or components by approval status (`approved` included) |
| `parts` | array | `policy_warnings` only: one `{id, name, title, summary, action, links}` per source with warnings, for one annotation each. `name` is its key in `breakdown`. Empty when Workbench does not count the sources apart |
| `links` | array | `{url, label}`: where the gate's findings are handled in Workbench: the pending list; for policy warnings the Identified tab and/or the Dependencies tab, by where the warnings are (license review when Workbench does not say); the security review; project components; the scan for a failed read |
| `top_matches_looked_up` | integer \| null | `pending_files` only: files whose top KB match was looked up (at most 100; 0 unless `--annotation-mode detailed`, since `summary` skips lookups). Files without one have no `top_match` and are rated `low` |
| `suppressed_by_vex` | integer \| null | `vulnerabilities` only: CVEs that VEX took out of `count` |

For one annotation per gate, as `--annotation-mode summary` makes, show each gate that has `passed`
false or an `action`: its `summary`, its `action` and its first link, at `risk`, or as failing when
`passed` is false. If it has `parts`, show those instead.

An empty `findings` list with every gate `ok` is a clean scan. Check `status` before you show "no
findings": a gate that could not be read is not a clean one.

## Findings

| Field | Type | Meaning |
|---|---|---|
| `id` | 64 hex characters | Stable fingerprint: SHA-256 of the kind and subject only, never of risk, blocking or message. Use it as the SCM's fingerprint, so a finding is tracked across runs and an option change never makes it look new |
| `kind` | enum | `pending_identification`, `policy_warning`, `vulnerability`, `component_approval`, `check_error` |
| `gate` | enum | The key in `gates` it belongs to; a `check_error`'s is the gate that could not be read |
| `rule_id` | string | The kind, refined: a key of the top-level `rules` (see below) |
| `risk` | enum | `critical`, `high`, `medium`, `low`, `info`. From the finding's content, never from options |
| `blocking` | boolean | Whether it fails its gate under the `--fail-on-*` options given |
| `title` | string | One line, plain text |
| `summary` | string | One sentence, plain text, with the facts that matter: the component, license, lines or names. For SCMs that don't render markdown: GitHub workflow commands, Azure `task.logissue`, Bitbucket annotation `summary`, SARIF `message.text`, SonarQube, Jenkins |
| `message` | string | Markdown. Ends with a `**Workbench**: [label](url)` line when there is a link. For SCMs that render it: GitHub check run output, job summaries, GitLab, Azure PR threads, Gerrit checks |
| `location` | object \| null | `{path, begin_line, end_line}`. `null` means the whole scan: everything except pending files |
| `component` | object \| null | `{name, version}`, a pending file's top match. `null` for grouped findings |
| `license` | object \| null | `{identifier, category}`: the license behind the risk |
| `links` | array | `{url, label}`: the Workbench page where the finding is resolved |
| `details` | object | Depends on `kind` (see below) |

`location.path` is relative to the directory `evaluate-gates` ran in, which is the repository root in
CI, with forward slashes. Lines are 1-based. `end_line` is inclusive, or `null` when only the start
is known. For blind scans the path is made repository-relative, and Workbench's own path is kept in
`details.workbench_path`.

### Rendering risk and blocking

Show `blocking` findings at the platform's top level, then map `risk` below it. The agent's own
annotators use this mapping for per-finding output (specified in the `gitlab-annotations` and
`github-annotations` OpenSpec changes):

| | GitLab Code Quality `severity` | SARIF `level` |
|---|---|---|
| `blocking: true` | `blocker` | `error` |
| `critical` | `critical` | `warning` |
| `high` | `major` | `warning` |
| `medium` | `minor` | `note` |
| `low`, `info` | `info` | `note` |

For one annotation per gate, the level comes from the gate: the platform's error level when any of
its findings is `blocking`, else its warning level (GitHub workflow commands: `error`, `warning`).

Findings with a `null` location belong at the platform's whole-report place, for example GitLab's
repository root or a GitHub job summary.

### `rules`

For SCMs that describe each rule once and point findings at it: SARIF `tool.driver.rules` (`id`,
`shortDescription`, `fullDescription`, `help`) and SonarQube's `rules`. Each entry is
`{name, description, help_url}`, all plain text.

| `rule_id` | Findings |
|---|---|
| `pending-identification/file` | Pending file without a partial top match |
| `pending-identification/snippet` | Pending file whose top match is `partial` |
| `policy-warning/files`, `policy-warning/dependencies` | Identified files, or dependencies, with policy warnings; `policy-warning` for the total when Workbench does not split it |
| `vulnerability/critical`, `/high`, `/medium`, `/low`, `/unscored` | Severity groups |
| `vulnerability/vex-suppressed` | The VEX-only finding |
| `component-approval/<status>` | Approval groups, status with dashes: `rejected`, `pending`, `not-requested`, … |
| `check-error` | A gate that could not be read |

For SARIF `security-severity`, use `details.max_base_score` of a vulnerability group.

## `details` by kind

### `pending_identification`: one per pending file

Located at the file. A snippet's location is its first matched block of lines; otherwise it's line 1.
Risk is `high` when the top match's file or component license is copyleft (`STRONG_COPYLEFT` or
`WEAK_COPYLEFT`), and `low` otherwise.

| Field | When | Meaning |
|---|---|---|
| `top_match` | The file was looked up and has a match | The best KB match: `component`, `version`, `author`, `match_type` (e.g. `full`, `partial`), `hits`, `matched_file` (its path in the component), `source_url`, `file_license`, `file_license_category`, `component_license`, `component_license_category` |
| `line_source` | The top match is `partial` | Where the lines came from. `highlighting` or `matched_lines`: lines read from the scanned files. `unavailable`: unknown (always for blind scans), so the location stays at line 1 |
| `matched_ranges` | Lines are known | Every block `{begin_line, end_line}` the snippet covers. `location` holds the first one; annotators that take one location per finding can list the rest in the message |
| `workbench_path` | The path was rewritten | Workbench's path, for blind scans |

`details` is `{}` for a file that wasn't looked up or has no match.

### `policy_warning`: one per source with warnings

Whole scan, risk `medium`. `details` is `{source, count}`:

| `rule_id` | `source` | `count` | Link |
|---|---|---|---|
| `policy-warning/files` | `files` | Identified files with policy warnings | The Identified tab |
| `policy-warning/dependencies` | `dependencies` | Dependencies with policy warnings | The Dependencies tab |
| `policy-warning` | `all` | The gate's total, when Workbench does not split it | License review |

Which policy rule each file or dependency triggers is shown in Workbench, not here.

### `vulnerability`: one per severity

Whole scan. Each finding is a group, titled "Components with Critical Severity Vulnerabilities" (or
High, Medium, Low, Unscored). It lists the components whose highest counted CVE has that severity,
and each component appears in exactly one group. Risk is the severity, with Unscored as `info`.
Blocking when the severity is at or above `--fail-on-vuln-severity`.

| Field | Meaning |
|---|---|
| `severity` | `critical`, `high`, `medium`, `low` or `unscored` |
| `suppressed_by_vex` | CVEs of this severity, in any component, that VEX took out of the gate. The message says e.g. "54 Critical CVEs are suppressed by VEX." |
| `max_base_score` | Highest CVSS base score among the group's counted CVEs, or `null` |
| `components[]` | `{name, version, counted, breakdown, max_base_score, kev, cves[]}`, most counted CVEs first. `breakdown` reads like "1 critical, 2 high". `kev`: any counted CVE is in CISA's Known Exploited Vulnerabilities catalog |
| `components[].cves[]` | `{cve, severity, base_score, cvss_version, vector, epss_score, kev, vex_state, suppressed}`, counted CVEs first, then the suppressed ones. `base_score` is 0–10 and `epss_score` 0–1, or `null` when unknown |

When VEX suppressed CVEs of a severity that has no group, they are reported in one extra finding,
"Vulnerabilities suppressed by VEX". It has risk `info`, is never blocking, and its
`details.suppressed_by_vex` maps severity to count, e.g. `{"low": 1}`.

A CVE is suppressed when its VEX state is `not_affected`, `false_positive`, `resolved`,
`resolved_with_pedigree` or `fixed`, unless `--ignore-vex` was given. `exploitable` and `in_triage`
are counted.

The fingerprint covers the severity and the sorted component list. A merge request that adds a
vulnerable component therefore shows as a new finding. Any change to the list, including a CVE
published between two runs, shows as one finding resolved and one new.

### `component_approval`: one per approval status

Whole scan. One finding for `rejected` ("Components rejected in Workbench are found in this scan",
risk `high`) and one for `pending` ("Components pending approval in Workbench", risk `low`). Any
other status, such as `not_requested`, gets a finding only when `--fail-on-approval-status` names
it. Blocking when the status is gated.

| Field | Meaning |
|---|---|
| `status` | The approval status |
| `components[]` | `{name, version, approver, comment}`, sorted by name and version |

The fingerprint covers the status and the component list, as for vulnerabilities.

### `check_error`: one per gate whose read failed

Whole scan, risk `medium`. Blocking when that gate's `--fail-on-*` option was given, because the gate
fails on read errors then. `details` is `{gate, error}`.

## Example

A pending snippet, abridged from [`gate-results.example.json`](gate-results.example.json):

```json
{
  "id": "…64 hex characters…",
  "kind": "pending_identification",
  "rule_id": "pending-identification/snippet",
  "risk": "low",
  "blocking": true,
  "title": "Pending identification: src/snippet.c",
  "summary": "src/snippet.c needs identification; top match zlib 1.3 (partial match, Zlib) at lines 2–3.",
  "message": "FossID found a file that needs identification: `src/snippet.c`.\n\n**Top match**: zlib 1.3 (partial match)\n\n…\n\n**Matched lines**: 2–3\n\n…",
  "location": { "path": "src/snippet.c", "begin_line": 2, "end_line": 3 },
  "component": { "name": "zlib", "version": "1.3" },
  "license": { "identifier": "Zlib", "category": "PERMISSIVE" },
  "links": [{ "url": "https://workbench.example.com/nui/scans/42/audit/all?path=c3JjL3NuaXBwZXQuYw%3D%3D", "label": "Identify this file in Workbench" }],
  "details": {
    "top_match": { "component": "zlib", "version": "1.3", "match_type": "partial", "file_license": "Zlib", "file_license_category": "PERMISSIVE", "…": "" },
    "line_source": "highlighting",
    "matched_ranges": [{ "begin_line": 2, "end_line": 3 }]
  }
}
```
