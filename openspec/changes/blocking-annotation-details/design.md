# Design

## Context

See proposal.md, the `gate-results` spec, and the `github-annotations` and `gitlab-annotations` changes, whose requirements this modifies. Today `services/gate_results/builder.py` builds every finding and then derives each gate's summary partly from them; `annotators/notes.py` takes a note's risk and blocking flag from the findings.

## Decisions

### 1. What each gate holds

| Gate | Summary, always | Details, only when they fail the job | Extra calls for details |
|---|---|---|---|
| Pending files | Number of files | Each file, its top match and lines | Top matches, first 100 files (as today) |
| Policy warnings | Files and dependencies with warnings | Each file; one list of dependencies; the rules broken | See decision 4 |
| Vulnerabilities | Components by worst severity, CVE total, number suppressed by VEX | One group per severity at or above the threshold | None |
| Component approvals | Components in each of the four statuses | One group per status in `--fail-on-approval-status` | None |
| Any gate that could not be read | That it could not be read | The error, when the gate can fail the job | None |

Approved components are never listed. Unrequested ones are listed only when their status is gated.

Summary texts, for example:

- `5 components have vulnerabilities: 1 critical, 4 high (12 CVEs). 3 CVEs are suppressed by VEX.`
- `13 components: 8 approved, 4 pending, 1 not requested.`

A component counts once, under its worst counted severity, as the detail groups already do. The gate still counts CVEs against the threshold, so its `count` and result do not change.

### 2. Two steps, one module per gate

`services/gate_results/builder.py` becomes:

| Module | Holds |
|---|---|
| `builder.py` | `build_summary(...)` and `add_details(...)`; calls each gate module in gate order |
| `gates/pending.py`, `policy.py`, `vulnerabilities.py`, `approvals.py` | `summarize(read, options, links)` and `findings(read, options, links, lookups)` |
| `gates/common.py` | Links, plurals, check errors and other shared helpers |
| `lookups.py` | The only module here that calls Workbench: top matches, and now policy files and dependencies |

`build_summary` returns a `GateResults` with gate entries and no findings. `add_details` returns a copy with the findings. Both work in memory; a target's file is written once, after the last step. Writing the JSON twice was considered and rejected: an interrupt between the writes would leave a file that looks complete, and no other target reads it.

If `add_details` raises, the command warns and annotates with the summary alone. Today such an error loses every annotation.

### 3. Notes come from summaries

A gate note needs to know whether it fails the job and its risk. A gate fails the job exactly when its entry has `passed: false`, so that is already there. Risk is set by each gate's `summarize` and kept off the JSON, because only GitLab's summary severity uses it. Policy keeps one note per source.

`notes.py` then reads no findings. Which gates get a note:

| Gate state | Note |
|---|---|
| Fails the job, for any reason, including an unsupported Workbench version | Yes |
| Could not be read | Yes |
| Found something to act on | Yes |
| Nothing found, or every component approved | No |

Note ids do not change, so GitLab keeps tracking its existing summary entries.

### 4. Policy details

Earlier work dropped findings per policy rule (`github-annotations`) because they repeated Workbench's rule list. These findings are per file instead, which a reviewer can act on in the diff.

- **Files:** read the rules with warnings, then the files under each (`scans/get_files_under_policy_rule`, one call per rule). A file that breaks several rules is one finding listing them.
- **Dependencies:** Workbench has no call for these. Read the rules with dependency warnings and match each dependency's license id or category against them. This is how Workbench counts them.
- **Check:** the lists must add up to the gate's own counts. If they do not, or a call fails, that source falls back to today's single finding with its count, after a warning.

Checked read-only on Workbench 2026.3.1, on all three scans there with warnings: 3, 1 and 6 files and 27 dependencies, each equal to Workbench's count, in at most 1.2 seconds. Three scans is a small sample, hence the check above.

### 5. `detailed` is summary plus details

| Target | `summary` | `detailed` adds |
|---|---|---|
| `github` | One annotation per note; gate table in the step summary | Findings table in the step summary; SARIF |
| `gitlab` | One entry per note | One entry per finding |
| `json` | Gate entries, empty `findings` | `findings` and `rules` |
| `sarif` | Not supported | Findings with a file |

GitLab's detailed report has only findings today. Without the summary entries, a gate that warns but does not fail would vanish from it.

With no `--fail-on-*` option there are no details. The command says so and runs as usual, rather than writing the same report as `summary` without explanation.

### 6. Severity

Every detail fails the job, so mapping blocking to the top level would make them all look alike. In GitLab, notes stay `blocker` when they fail the job and details use the risk mapping. SARIF stays `error`: it has only three levels and already carries `risk` as a property.

### 7. JSON contract

`schema_version` stays `"1"`, because no release has written this file. Gate entries gain `breakdown`, a map of label to number: policy by source, vulnerabilities as components by severity, approvals by status. `blocking` stays on findings, always true, so annotators outside this repository keep working. The `vulnerability/vex-suppressed` finding goes away; the summary has the number.

## Risks / Trade-offs

- [Dropping a `--fail-on-*` option makes its entries look resolved in GitLab and code scanning] → Documented: use the same options on the default branch and on merge requests.
- [Policy entries get new fingerprints] → In GitLab's `detailed` mode they show once as resolved and new. Only edge builds have these modes.
- [Unrequested components now cause a summary annotation on projects that do not use approvals] → They are what the summary is for; it is one annotation per run. See the open question.
- [A whole-scan finding and its gate's note both sit at `.` in GitLab] → The note gives the count, the finding names the components.

## Open Questions

1. Should a gate that found only unrequested components get a note, or only appear in the step summary and JSON? Drafted as a note.
2. Should policy files be capped like top matches? Drafted without a cap: one call returns all files of a rule. Check with a large scan.
