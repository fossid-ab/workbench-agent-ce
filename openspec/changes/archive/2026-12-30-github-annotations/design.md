# Design

## Context

See proposal.md and the `gate-results` spec (archived change `gate-results-output`), which defines the model, the risk and blocking rules and the annotator interface (`detect`, `write`).

## Decisions

### 1. CLI

| Option | Behavior |
|---|---|
| `--annotate [TARGET]` | `auto` (the default when bare) or a registered annotator name. Choices come from the registry. Opt-in |
| `--annotation-mode MODE` | `summary` (default) or `detailed`; requires `--annotate` |
| `--annotation-file-path PATH` | Output file for annotators that write one in the chosen mode; requires `--annotate` |

A target writes only its own output. One path option therefore covers every target, and `--annotate json` replaces `--gate-result-save-path`. What that gives up is the JSON next to a CI's annotations from one run; GitHub's job summary lists every finding instead. `json` and `sarif` (`services/annotators/files.py`) are file targets for other tools: never detected, only named. `--annotate json --annotation-mode detailed` is how to get the JSON with top matches and no annotations. A named target runs outside its CI too (`--annotate github` prints the commands locally), which keeps annotators testable.

### 2. Annotation modes

The modes say what the user wants to see, not how an SCM draws it; each annotator maps them to its own UI and lists the ones it supports (`Annotator.modes`, the first being its fallback). A mode an annotator lacks falls back to its first with a warning.

| Mode | Shows | Workbench calls |
|---|---|---|
| `summary` | One annotation per gate with findings | The gates' own only |
| `detailed` | Every finding, with its file, lines and top match | Plus top matches (up to 100 files) |
| `diff` (`annotation-diff-mode`) | Gate summaries, plus findings in the files the change touches | Lookups for those files only |

`summary` is JT's fast report (PR #53) under a name that says what it is for: summaries need nothing beyond the gates' reads, so the builder skips the lookups (`look_up=False`). The mode alone decides the lookups. The JSON has the same shape in every mode; `top_matches_looked_up` is 0 when they were skipped.

### 3. Gate summaries in the model

Each finding carries its `gate`, and each gate entry a plain-text `summary` and `links`, built from the gates' own reads, so all annotators word one-per-gate annotations alike:

| Gate | Summary |
|---|---|
| Pending files | `5 files are pending identification.` |
| Policy warnings | `This scan has 573 policy warnings: 51 in identified files, 522 in dependencies.` (or `…, all in identified files.`) |
| Vulnerabilities | `109 counted vulnerabilities: 20 critical, 50 high, 39 medium; 9 suppressed by VEX.` |
| Component approvals | `3 components are not approved: 1 rejected, 2 pending.` |
| A failed read | The check error's summary |

Summaries name no files or components: which ones come first would depend on lookups `summary` mode skips, and the link leads to the full list. Links are the gate's Workbench pages, each with a label saying what to do there: the pending list; for policy warnings, the Identified tab for warnings in identified files and the Dependencies tab for those in dependencies (from the counts the policy gate already reads; license review when Workbench gives no split); the security review; project components; the scan for a failed read. The GitHub annotation lists every link, as `<label>: <url>`, and the job summary's gate table shows each gate's summary and links. A gate with no findings has an empty summary.

### 4. GitHub workflow commands

One per gate with findings, in gate order: `::<level> title=FossID: <Gate>[ gate failed]::<gate summary>%0A<label>: <link>` for each gate link. Policy warnings are the exception: one per source, identified files first, each titled with its finding (`FossID: Identified files with policy warnings`, `FossID: Dependencies with policy warnings`), with its count and its tab ("51 identified files have policy warnings."); the rule each one triggers is left to Workbench. The level is `error` when any of the gate's findings is blocking (the gate fails the job), else `warning`. A check error's title is its own (`FossID: Could not read vulnerabilities`). There are at most five annotations, so GitHub's limit of 10 errors and 10 warnings per step is never reached. They carry no `file`, so they show on the run page and the commit's checks, on pull requests and on `workflow_dispatch`, `push` or `schedule` runs alike. GitHub's escaping applies: `%`, CR and LF everywhere, and `:` and `,` in properties; escaping newlines also keeps text from starting a command of its own.

### 5. Step summary

When `GITHUB_STEP_SUMMARY` is set, the annotator appends markdown in both modes: the overall result with a link to the scan, a table of the four gates, and a table of every finding (whether it fails the job, risk, title and summary, location, Workbench link). GitHub refuses a step summary over 1 MiB, so rows stop before `SUMMARY_MAX_BYTES = 1,000,000` with a line pointing to Workbench.

### 6. SARIF in `detailed` mode

GitHub shows at most 10 inline annotations per level per step, too few for every finding, so `detailed` writes SARIF 2.1.0 (`services/annotators/sarif.py`, reusable by other SARIF readers) to `--annotation-file-path`, default `fossid-gate-results.sarif`, for `github/codeql-action/upload-sarif`. Code scanning then shows the findings without a cap, tracks them across runs and limits pull request alerts to the diff. The gate annotations and step summary are printed as in `summary`.

- Only findings with a location become results, since SARIF results need a file; whole-scan findings stay in the gate annotations and step summary.
- Rules are the used entries of `GateResults.rules` (`shortDescription` its name, `fullDescription` its description, `helpUri`).
- Level: blocking `error`, risk `critical` or `high` `warning`, otherwise `note`.
- `message.text` is the summary plus the Workbench link; `message.markdown` the finding's message.
- `artifactLocation.uri` is the percent-encoded path relative to `%SRCROOT%`; `region` has `startLine` and, when known, `endLine`.
- `partialFingerprints["fossidFindingId/v1"]` is the finding's `id`.

Code scanning needs GitHub Advanced Security on private repositories and `security-events: write`, and fork pull requests cannot upload; that is why `summary`, which needs neither, is the default.

### 7. Detection and failure handling

`GITHUB_ACTIONS == "true"`. CIs set their own variables, so registry order only matters for unusual environments; GitHub is registered first because it lands first. `auto` finding no CI, or an annotator exception, prints a warning naming what was skipped; the return value is unchanged.

### 8. Policy warnings

Policy findings come from the policy gate's own counter, which splits warnings into identified files and dependencies: one finding per source (`policy-warning/files`, `policy-warning/dependencies`), with its count and a link to the Identified or Dependencies tab. Rules are not looked up: the call to action is enough, and Workbench shows which rule each file or dependency triggers. Per-file findings for `detailed` (`scans.get_files_under_policy_rule`, one call per rule, which lists exactly the files each rule counts) are left for later. Without a split, one `policy-warning` finding carries the total.

### 9. Gate notes and layout

What `summary` mode shows is SCM-neutral, so it lives in `services/annotators/notes.py`: `gate_notes(results)` gives one `Note` per gate with findings (per source for policy, the check error's title for an unread gate), with its summary, links, blocking flag, highest risk and a stable `id`. GitHub renders each as a workflow command; GitLab's `summary` mode renders each as a Code Quality entry. `resolve_annotator` (picked before the build, since the mode decides the lookups) and `run_annotator` live in `services/annotators`, keeping the handler to the gates. The top-match lookups, `detailed` mode's only extra calls, live in `gate_results/lookups.py`.

## Risks / Trade-offs

- [No inline annotations in `summary`] → gate annotations show on the run and checks, not on changed lines; `diff` adds inline ones for the change, and `detailed` puts every file finding in code scanning.
- [`summary` JSON has no top matches] → pending-file risk is `low` throughout; `detailed` looks them up, and `top_matches_looked_up` tells the two apart.
- [SARIF needs code scanning] → opt-in; the gate annotations and step summary still work without it.
