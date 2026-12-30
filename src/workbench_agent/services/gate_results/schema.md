# Gate results JSON (schema version 1)

`workbench-agent evaluate-gates --annotate json` writes what the four gates found as one JSON file, independent of any SCM. Annotators, the agent's own and anyone else's, render it in
an SCM's review UI: GitLab Code Quality, GitHub annotations, and so on.

| File | What it is |
|---|---|
| [`gate-results.schema.json`](gate-results.schema.json) | The contract: JSON Schema, draft 2020-12. In Python: `from workbench_agent.services.gate_results import load_schema` |
| [`gate-results.example.json`](gate-results.example.json) | A complete example, with every kind of finding |
| This file | The field reference, and how to render findings |

Tests check the gates' output and the example against the schema, so all three stay in step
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
| `findings` | array | What fails the job under the `--fail-on-*` options, with `--annotation-mode detailed` only (see below). Sorted by risk, kind, location path and title |
| `rules` | object | The rules the findings use, keyed by `finding.rule_id` (see below). Empty without findings |

### `gates`

Keys: `pending_files`, `policy_warnings`, `vulnerabilities`, `component_approvals`.

| Field | Type | Meaning |
|---|---|---|
| `status` | `ok` \| `failed` \| `not_supported` | `failed`: the read failed, and `summary` says why. `not_supported`: this Workbench version has no such check (approvals before 2026.3.0) |
| `enabled` | boolean | Whether the gate's `--fail-on-*` option was given |
| `passed` | boolean | |
| `count` | integer | Pending files, policy warnings, counted vulnerabilities (after VEX), or scan components |
| `summary` | string | One sentence, plain text, on what the gate found, from its own reads, such as `5 files have matches to review.` Names no files or components. Empty when the gate found nothing |
| `action` | string | The next step, one sentence, plain text, such as `Review them in Workbench.` Empty when there is nothing to do |
| `risk` | enum | The highest risk of what the gate found, `info` for nothing. Never depends on options |
| `breakdown` | object | What `summary` counts, only those present: policy warnings by source (`files`, `dependencies`), components by highest counted severity, or components by approval status (`approved` included) |
| `parts` | array | `policy_warnings` only: one `{id, name, title, summary, action, links}` per source with warnings, for one annotation each. `name` is its key in `breakdown`. Empty when Workbench does not count the sources apart |
| `links` | array | `{url, label}`: where the gate's findings are handled in Workbench: the pending list; for policy warnings the Identified tab and/or the Dependencies tab, by where the warnings are (license review when Workbench does not say); the security review; project components; the scan for a failed read |
| `top_matches_looked_up` | integer \| null | `pending_files` only: files whose top KB match was looked up (at most 100; 0 unless pending files fail the job and the mode is `detailed`). Files without one have no `top_match` and are rated `low` |
| `suppressed_by_vex` | integer \| null | `vulnerabilities` only: CVEs that VEX took out of `count` |
| `checked` | boolean | `false` when nothing the gate covers was ever scanned, such as pending files without a KB scan. It passes, but `count` 0 does not mean that all is well: `summary` says which scan is missing |
| `coverage` | string | One sentence, plain text, when only files or only dependencies were scanned, such as `No KB scan has run: only dependencies were checked.` Empty otherwise |

For one annotation per gate, as `--annotation-mode summary` makes, show each gate that has `passed`
false or an `action`: its `summary`, its `action` and its first link, at `risk`, or as failing when
`passed` is false. If it has `parts`, show those instead.

An empty `findings` list does not mean a clean scan: it is also empty in `summary` mode, without
`--fail-on-*` options, and for gates that only warn. Use the gates for what was found.

## Findings

| Field | Type | Meaning |
|---|---|---|
| `id` | 64 hex characters | Stable fingerprint: SHA-256 of the kind and subject only, never of risk, blocking or message. Use it as the SCM's fingerprint, so a finding is tracked across runs and an option change never makes it look new |
| `kind` | enum | `pending_identification`, `policy_warning`, `vulnerability`, `component_approval`, `check_error` |
| `gate` | enum | The key in `gates` it belongs to; a `check_error`'s is the gate that could not be read |
| `rule_id` | string | The kind, refined: a key of the top-level `rules` (see below) |
| `risk` | enum | `critical`, `high`, `medium`, `low`, `info`. From the finding's content, never from options |
| `blocking` | `true` | Every finding fails its gate under the `--fail-on-*` options given. Anything else the gates found is in their summaries |
| `title` | string | One line, plain text |
| `summary` | string | What was found: one sentence, plain text |
| `action` | string | What to do about it: one sentence, plain text. When it ends with "in Workbench", the first of `links` is where. For SCMs that don't render markdown, such as Azure `task.logissue`, SARIF `message.text`, SonarQube and Jenkins, show `summary`, `action` and that link's URL |
| `message` | string | Markdown: the summary and the linked action, then what does not fit in them, such as the matched lines or every component. For SCMs that render it: GitHub check run output, job summaries, GitLab, Azure PR threads, Gerrit checks |
| `location` | object \| null | `{path, begin_line, end_line}`. `null` means the whole scan: everything except pending files and identified files with policy warnings |
| `component` | object \| null | `{name, version}`: a pending file's top match, or a rejected component. `null` for the others |
| `license` | object \| null | `{identifier, category}`: the license behind the risk |
| `links` | array | `{url, label}`: the Workbench page where the finding is resolved |
| `details` | object | Depends on `kind` (see below) |
| `parts` | array | For findings that group dependencies: one part for each whose manifest is known (see below). Empty for the others |

`location.path` is relative to the directory `evaluate-gates` ran in, which is the repository root in
CI, with forward slashes. Lines are 1-based. `end_line` is inclusive, or `null` when only the start
is known. For blind scans the path is made repository-relative, and Workbench's own path is kept in
`details.workbench_path`.

### `parts`: grouped dependencies, each at its manifest

A finding about dependencies covers the whole scan, so tools that need a file, such as code
scanning, cannot show it. Its `parts` can be: show the finding, or its parts, never both. The
finding always covers every dependency; `parts` only those whose manifest is known.

| Field | Meaning |
|---|---|
| `id` | Fingerprint of the kind, the manifest and the dependency's name and version |
| `component` | `{name, version}` |
| `summary`, `action`, `message` | As for a finding. The page is the finding's first link. `summary` names the direct dependency that brings in a transitive one |
| `location` | The manifest: the line that names the direct dependency, or line 1 when none does |

The manifest is the one Workbench reports, or the one in the checkout that declares the project's
name (npm, Yarn, pnpm, Composer, PyPI, Poetry, Cargo, Go). Run `evaluate-gates` in the checkout, or
mount it, for these. A dependency gets no part when neither gives a file.

### Rendering risk and blocking

Show what fails the job, so every finding and each gate with `passed` false, at the platform's top
level: `blocker` in GitLab Code Quality, `error` in SARIF and GitHub workflow commands. For a gate
that passed, use a warning level, or its `risk` where there are more: the agent's GitLab report maps
`critical`, `high`, `medium`, `low` and `info` to `critical`, `major`, `minor`, `info` and `info`.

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
| `vulnerability/critical`, `/high`, `/medium`, `/low` | Severity groups |
| `component-approval/<status>` | A rejected component, or the components with another status, status with dashes: `rejected`, `pending`, `not-requested`, … |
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

### `policy_warning`: one per identified file, and one for all dependencies

Risk `medium`. A file's finding is located at line 1 of the file. The dependencies' finding covers
the whole scan.

| Finding | `rule_id` | `details` |
|---|---|---|
| One identified file | `policy-warning/files` | `{source: "files", rules, licenses}`, and `workbench_path` as for pending files |
| All dependencies | `policy-warning/dependencies` | `{source: "dependencies", count, dependencies}`, each dependency `{name, version, license, rules}` |
| How many, without a list | either of these, or `policy-warning` | `{source, count}`, whole scan |

`rules` says which policy rules are triggered, as `{license, category}`: one of the two is filled,
for example `GPL-2.0-only` or `STRONG_COPYLEFT`. A file that triggers several is still one finding.

`licenses` names the licenses that trigger them: the file's own, or those of the component it was
identified as. They are looked up for up to 100 files, and left empty unless one is found for every rule.

The agent checks each list against the gate's own count. When it does not add up, or cannot be read,
that source is one finding with its count. So is the total, with `source` `all`, when Workbench does
not count files and dependencies apart.

A file's fingerprint covers its path. The dependencies' covers the list, as for vulnerabilities.

### `vulnerability`: one per severity that fails the job

Whole scan. Each finding is a group, titled "Components with critical vulnerabilities" (or high,
medium, low), for each severity at or above `--fail-on-vuln-severity`. It lists the components
whose highest counted CVE has that severity, so a component is in one group at most. Risk is the
severity. Components whose CVEs have no severity score never fail the job.

| Field | Meaning |
|---|---|
| `severity` | `critical`, `high`, `medium` or `low` |
| `suppressed_by_vex` | CVEs of this severity, in any component, that VEX took out of the gate. The message says e.g. "54 Critical CVEs are suppressed by VEX." |
| `max_base_score` | Highest CVSS base score among the group's counted CVEs, or `null` |
| `components[]` | `{name, version, counted, breakdown, max_base_score, kev, cves[]}`, most counted CVEs first. `breakdown` reads like "1 critical, 2 high". `kev`: any counted CVE is in CISA's Known Exploited Vulnerabilities catalog |
| `components[].cves[]` | `{cve, severity, base_score, cvss_version, vector, epss_score, kev, vex_state, suppressed}`, counted CVEs first, then the suppressed ones. `base_score` is 0–10 and `epss_score` 0–1, or `null` when unknown |

A CVE is suppressed when its VEX state is `not_affected`, `false_positive`, `resolved`,
`resolved_with_pedigree` or `fixed`, unless `--ignore-vex` was given. `exploitable` and `in_triage`
are counted.

The fingerprint covers the severity and the sorted component list. A merge request that adds a
vulnerable component therefore shows as a new finding. Any change to the list, including a CVE
published between two runs, shows as one finding resolved and one new.

### `component_approval`: one per rejected component, and one per other status that fails the job

Whole scan, and only for the statuses that `--fail-on-approval-status` names. Each `rejected`
component has its own finding (risk `high`), as each needs its own fix; the summary gives the reason
from Workbench, up to 200 characters. Any other status, such as `pending` or `not_requested` (risk
`low`), has one finding for all its components. No text names the approver.

| Field | Meaning |
|---|---|
| `status` | The approval status |
| `components[]` | `{name, version, approver, comment}`, sorted by name and version. One for `rejected` |

The fingerprint covers the status and the components, as for vulnerabilities.

### `check_error`: one per failing gate whose read failed

Whole scan, risk `medium`. Only when that gate's `--fail-on-*` option was given, because the gate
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
  "title": "Matches to review: src/snippet.c",
  "summary": "Part of this file matches zlib 1.3, licensed as Zlib.",
  "action": "Review it in Workbench.",
  "message": "Part of this file matches zlib 1.3, licensed as Zlib. [Review it in Workbench](https://workbench.example.com/nui/scans/42/audit/all?path=c3JjL3NuaXBwZXQuYw%3D%3D).\n\n**Top match**: zlib 1.3 (partial match)\n\n**License**: Zlib (PERMISSIVE)\n\n**Matched lines**: 2–3",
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
