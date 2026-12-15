# Design

## Context

See proposal.md and `gate-results-output`, which defines the model, the risk and blocking rules and the annotator interface (`detect`, `write`).

## Decisions

### 1. CLI

| Option | Behavior |
|---|---|
| `--annotate [TARGET]` | `auto` (the default when bare) or a registered annotator name. Choices come from the registry. Opt-in |
| `--annotation-mode MODE` | `summary` (default) or `detailed`; requires `--annotate` |
| `--annotate-path PATH` | Output file for annotators that write one in the chosen mode; requires `--annotate` |

With `--annotate` and no save path, the JSON goes to `fossid-gate-results.json` in the working directory, written before the annotator runs so it exists for debugging when the annotator fails. A named target runs outside its CI too (`--annotate github` prints the commands locally), which keeps annotators testable. The handler builds the model once; a JSON write error still runs the annotator on it.

### 2. Annotation modes

The modes say what the user wants to see, not how an SCM draws it; each annotator maps them to its own UI and lists the ones it supports (`Annotator.modes`, the first being its fallback). A mode an annotator lacks falls back to its first with a warning.

| Mode | Shows | Workbench calls |
|---|---|---|
| `summary` | One annotation per gate with findings | The gates' own only |
| `detailed` | Every finding, with its file, lines and top match | Plus top matches (up to 100 files) and policy rules |
| `diff` (`annotation-diff-mode`) | Gate summaries, plus findings in the files the change touches | Lookups for those files only |

`summary` is JT's fast report (PR #53) under a name that says what it is for: summaries need nothing beyond the gates' reads, so the builder skips the lookups (`look_up=False`). `--gate-result-save-path` without `--annotate` keeps looking them up, as before. The JSON has the same shape in every mode; `top_matches_looked_up` is 0 when they were skipped.

### 3. Gate summaries in the model

Each finding carries its `gate`, and each gate entry a plain-text `summary` and `links`, built from the gates' own reads, so all annotators word one-per-gate annotations alike:

| Gate | Summary |
|---|---|
| Pending files | `5 files are pending identification.` |
| Policy warnings | `This scan has 3 policy warnings.` |
| Vulnerabilities | `109 counted vulnerabilities: 20 critical, 50 high, 39 medium; 9 suppressed by VEX.` |
| Component approvals | `3 components are not approved: 1 rejected, 2 pending.` |
| A failed read | The check error's summary |

Summaries name no files or components: which ones come first would depend on lookups `summary` mode skips, and the link leads to the full list. Links are the gate's Workbench page (pending list, license review, security review, project components; the scan for a failed read). A gate with no findings has an empty summary.

### 4. GitHub workflow commands

One per gate with findings, in gate order: `::<level> title=FossID: <Gate>[ gate failed]::<gate summary>%0AReview in Workbench: <gate link>`. The level is `error` when any of the gate's findings is blocking (the gate fails the job), else `warning`. A check error's title is its own (`FossID: Could not read vulnerabilities`). There are at most four annotations, so GitHub's limit of 10 errors and 10 warnings per step is never reached. They carry no `file`, so they show on the run page and the commit's checks, on pull requests and on `workflow_dispatch`, `push` or `schedule` runs alike. GitHub's escaping applies: `%`, CR and LF everywhere, and `:` and `,` in properties; escaping newlines also keeps text from starting a command of its own.

### 5. Step summary

When `GITHUB_STEP_SUMMARY` is set, the annotator appends markdown in both modes: the overall result with a link to the scan, a table of the four gates, and a table of every finding (whether it fails the job, risk, title and summary, location, Workbench link). GitHub refuses a step summary over 1 MiB, so rows stop before `SUMMARY_MAX_BYTES = 1,000,000` with a line pointing to the gate results JSON.

### 6. SARIF in `detailed` mode

GitHub shows at most 10 inline annotations per level per step, too few for every finding, so `detailed` writes SARIF 2.1.0 (`services/annotators/sarif.py`, reusable by other SARIF readers) to `--annotate-path`, default `fossid-gate-results.sarif`, for `github/codeql-action/upload-sarif`. Code scanning then shows the findings without a cap, tracks them across runs and limits pull request alerts to the diff. The gate annotations and step summary are printed as in `summary`.

- Only findings with a location become results, since SARIF results need a file; whole-scan findings stay in the gate annotations and step summary.
- Rules are the used entries of `GateResults.rules` (`shortDescription` its name, `fullDescription` its description, `helpUri`).
- Level: blocking `error`, risk `critical` or `high` `warning`, otherwise `note`.
- `message.text` is the summary plus the Workbench link; `message.markdown` the finding's message.
- `artifactLocation.uri` is the percent-encoded path relative to `%SRCROOT%`; `region` has `startLine` and, when known, `endLine`.
- `partialFingerprints["fossidFindingId/v1"]` is the finding's `id`.

Code scanning needs GitHub Advanced Security on private repositories and `security-events: write`, and fork pull requests cannot upload; that is why `summary`, which needs neither, is the default.

### 7. Detection and failure handling

`GITHUB_ACTIONS == "true"`. CIs set their own variables, so registry order only matters for unusual environments; GitHub is registered first because it lands first. `auto` finding no CI, or an annotator exception, prints a warning naming what was skipped; the return value is unchanged.

## Risks / Trade-offs

- [No inline annotations in `summary`] → gate annotations show on the run and checks, not on changed lines; `diff` adds inline ones for the change, and `detailed` puts every file finding in code scanning.
- [`summary` JSON has no top matches] → pending-file risk is `low` throughout; `--gate-result-save-path` without `--annotate`, or `detailed`, looks them up.
- [SARIF needs code scanning] → opt-in; the gate annotations and step summary still work without it.
