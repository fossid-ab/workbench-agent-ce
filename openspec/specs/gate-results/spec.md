# gate-results Specification

## Purpose
The SCM-neutral record of what `evaluate-gates` found: gate entries, findings with risk, blocking and Workbench links, and the rules they cite, written as JSON (`gate-results.schema.json`) for annotators and other tools. This is the collaboration surface for `services/gate_results/`.

## Requirements

### Requirement: Gate results model
The gate results SHALL hold `schema_version` `"1"`, the generator name and version, the generation time, the Workbench URL and version, the project and scan with their Workbench page URLs when known, one entry per gate, the overall result, a list of findings, and the rules those findings use. Each gate entry MUST give its read status (`ok`, `failed` or `not_supported`), whether its `--fail-on-*` option was given, whether it passed, and its count.

#### Scenario: Clean scan
- **WHEN** every gate reads successfully and finds nothing
- **THEN** the results have every gate at status `ok` and an empty findings list

### Requirement: Published schema
The gate results JSON MUST validate against `services/gate_results/gate-results.schema.json` (JSON Schema draft 2020-12) for its `schema_version`. The schema SHALL be shipped with the package, readable through `load_schema()`, and documented field by field in `schema.md` next to it with a complete example file. A change to the JSON's fields MUST update the schema, the reference and the example together.

#### Scenario: Output drifts from the schema
- **WHEN** the builder writes a field the schema does not define
- **THEN** the schema test fails

### Requirement: Gate summaries and links
Every gate entry SHALL have a plain-text `summary` of what it found, the `risk` of it, a `breakdown` of its counts, one of its `parts` per source of policy warnings, and `links` to where its findings are handled in Workbench, built from the gates' own reads and never from findings. They MUST be the same in every mode. What it counts is defined in the spec of each gate.

#### Scenario: Same entries in both modes
- **WHEN** the same scan is evaluated in `summary` and in `detailed` mode
- **THEN** the summaries, breakdowns and links of the gates are the same

### Requirement: Gate summary text
A gate's summary MUST name no files or components, MUST be empty when the gate found nothing, and SHALL say so when the gate could not be read, was not checked or is not supported. The text follows the message requirements below.

#### Scenario: Clean gate
- **WHEN** no file is pending
- **THEN** the pending files gate's summary is empty

### Requirement: Finding fields and order
Each finding MUST have an `id`, `kind`, `rule_id`, `risk`, `blocking`, a plain-text `title`, a one-sentence plain-text `summary`, a markdown `message` and `location`, which is a path with begin and end line or null for the whole scan. It SHALL have `component`, `license`, `links` and kind-specific `details` when known. Findings MUST be sorted blocking first, then by risk from `critical` to `info`, then by kind, location path and title.

#### Scenario: Blocking sorts first
- **WHEN** a non-blocking `critical` finding and a blocking `low` finding are present
- **THEN** the blocking finding is listed first

### Requirement: Finding gate
Every finding SHALL name its gate: `pending_files`, `policy_warnings`, `vulnerabilities` or `component_approvals`. A check error's gate SHALL be the gate that could not be read.

#### Scenario: Check error gate
- **WHEN** the policy warnings read fails
- **THEN** its check error finding has gate `policy_warnings`

### Requirement: Rules for SCM rule lists
Each finding's `rule_id` SHALL refine its kind (for example `pending-identification/snippet`, `vulnerability/critical`, `component-approval/rejected`). The results SHALL hold `rules`, a map from every `rule_id` the findings use, and no other, to a plain-text name, description and help URL, so that SARIF and SonarQube exporters can list rules without their own text.

#### Scenario: Rules follow findings
- **WHEN** the findings are one pending file and one critical vulnerability group
- **THEN** `rules` holds exactly `pending-identification/file` and `vulnerability/critical`

### Requirement: Stable fingerprints
A finding's `id` MUST be derived only from its kind and subject: the repository-relative file path, the rejected component's name and version, or for a grouped component or dependency finding its severity, approval status or source and the sorted names and versions it lists. It MUST NOT depend on message, risk, the policy rules broken or the options given.

#### Scenario: Option changes blocking
- **WHEN** the same pending file is reported in two runs with `--fail-on-pending`, one of them also with `--fail-on-policy`
- **THEN** both findings have the same `id`

### Requirement: Blocking follows the gate options
Findings SHALL be held only in `detailed` mode, and only those that fail their gate under the options given, as the gate's own spec defines. Every finding MUST have `blocking` true.

#### Scenario: Summary mode
- **WHEN** a file is pending with `--fail-on-pending` in `summary` mode
- **THEN** the findings list is empty and the gate entry has `passed` false and count 1

### Requirement: Risk follows content
Risk MUST NOT depend on gate options. The spec of each gate gives the risk of its findings. A check error MUST be `medium`.

#### Scenario: Two thresholds
- **WHEN** the same critical vulnerability is evaluated with `--fail-on-vuln-severity high` and then `critical`
- **THEN** its finding has risk `critical` both times

### Requirement: Read errors are findings
When a gate's read fails, its entry MUST have status `failed`, and in `detailed` mode the results MUST hold one `check_error` finding for it with a null location when that gate's `--fail-on-*` option is given. An unsupported gate MUST have status `not_supported` and produce no finding.

#### Scenario: Policy read fails
- **WHEN** reading policy warnings returns an API error and `--fail-on-policy` is set in `detailed` mode
- **THEN** the policy gate entry has status `failed` and the results hold a `check_error` finding

#### Scenario: Advisory read fails
- **WHEN** reading policy warnings returns an API error without `--fail-on-policy`
- **THEN** the policy gate entry has status `failed`, its summary says it could not be read, and there is no finding

### Requirement: Repository-relative paths
File findings MUST be located at the path relative to the working directory: a leading `./` dropped, a path that read as absolute lies in the working directory made relative to it, or a first folder named like the working directory dropped when the rest exists there. A changed path SHALL keep Workbench's in the details, which Workbench links and lookups use.

#### Scenario: Blind scan with an absolute path
- **WHEN** a blind scan of `/repo` stores `repo/src/a.c` and evaluate-gates runs in `/repo`
- **THEN** the finding is located at `src/a.c`

### Requirement: Workbench links
When links are available, each finding SHALL link to the Workbench page where it is resolved, which the spec of its gate names.

#### Scenario: Links cannot be read
- **WHEN** the link lookup fails
- **THEN** the findings are reported without links

### Requirement: Dependency parts
A finding that groups dependencies SHALL have in `parts` one entry per dependency whose manifest is known: a stable id, the component, a summary, action and message, and the manifest's location. Every other finding's `parts` MUST be empty. A part SHALL be at the line that names the direct dependency, or line 1 when none does, and its summary SHALL name the direct dependency when that is another one. The finding itself MUST still cover every dependency.

#### Scenario: Transitive dependency
- **WHEN** a vulnerable dependency comes with `tap`, which `package.json` lists on line 42
- **THEN** its part is at `package.json` line 42 and says that `tap` brings it in

### Requirement: Manifests are never guessed
The manifest MUST be one that Workbench reports, or one in the checkout that declares the project's name. When there is none, the dependency MUST have no part. A path outside the checkout MUST NOT be used or read.

#### Scenario: Another repository's checkout
- **WHEN** `evaluate-gates` runs in a checkout whose manifests declare other projects
- **THEN** the dependencies have no parts

### Requirement: Message texts
Every gate entry with something to say and every finding SHALL have a `summary`, saying what was found, and an `action`, saying what to do. A gate entry's `action` MUST be empty when there is nothing to do. Unless stated otherwise, the action is `Review it in Workbench.` or, for several, `Review them in Workbench.`

#### Scenario: License not known
- **WHEN** a pending file matches lib 1.0 and no license is known
- **THEN** its summary is `This file matches lib 1.0.`

#### Scenario: One pending file
- **WHEN** one file is pending
- **THEN** the gate's summary is `1 file has matches to review.` and its action `Review it in Workbench.`

### Requirement: Message style
Counts of one MUST use singular forms. Lists SHALL name at most three items, then `and N more`. An unknown part, such as a license or reason, MUST be left out with the words around it. Texts MUST NOT repeat the finding's path or lines, or name an approver.

#### Scenario: Rejected component with an approver
- **WHEN** a user rejected openssl 1.1.1 with the comment `GPL not allowed`
- **THEN** the finding's summary gives the comment, its details give the approver, and no text names them

### Requirement: Markdown messages
A finding's `message` SHALL be markdown that starts with its summary and action and adds what does not fit in them: the match's source, the matched lines, the policy rules, or every component up to the message limit.

#### Scenario: More components than the summary names
- **WHEN** 5 components have critical vulnerabilities
- **THEN** the summary names 3 and says `and 2 more`, and the message lists all 5

### Requirement: Messages for gates that could not be checked
A gate whose read failed SHALL say `<Gate> could not be checked: <error>.` with the action `Re-run the job. If it fails again, check Workbench.`

#### Scenario: Policy read fails
- **WHEN** reading policy warnings fails with `timeout`
- **THEN** the summary is `Policy warnings could not be checked: timeout.`

### Requirement: What a gate checked
Each gate entry SHALL have `checked`, false when nothing the gate covers was ever scanned, and `coverage`, a sentence when only files or only dependencies were scanned. A gate that is not checked MUST pass, with status `ok`, a summary naming the missing scan, and an action only when its `--fail-on-*` option was given.

#### Scenario: Results without a KB scan
- **WHEN** only dependency analysis has run
- **THEN** the pending files entry has `checked` false, and the vulnerabilities entry has `checked` true and a `coverage` sentence
