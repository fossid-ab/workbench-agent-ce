# Design

## Context

`_check_vulnerabilities_gate` (`handlers/evaluate_gates.py`) calls `client.vulnerability.list_scan_vulnerabilities(scan_code)`, which pages through `vulnerabilities.list_vulnerabilities` with `scan_code`, and counts rows by `severity` into `critical` / `high` / `medium` / `low` / `other`. `--fail-on-vuln-severity` fails the gate when any row at or above the threshold exists.

Each row is one (component, CVE) pair in the scan. Workbench attaches that pair's VEX statement to the row (`CveRepository`, joined on `vulnerability_exploitability.scan_id = <this scan>`), so the VEX is the scan's own, never another scan's:

| Row field | CycloneDX `analysis` |
|-----------|----------------------|
| `vuln_exp_id` | present when a statement exists |
| `vuln_exp_status` | `state` |
| `vuln_exp_justification` | `justification` |
| `vuln_exp_response` | `response` |

Workbench's Security Review UI groups the stored states into buckets (`ListVulnerabilitiesRequestData::VEX_UI_TO_PLATFORM_STATUSES`):

| UI bucket | Stored states |
|-----------|---------------|
| Open | none |
| In review | `in_triage`, `unknown` |
| Not affected | `not_affected`, `false_positive` |
| Affected | `affected`, `exploitable` |
| Fixed | `fixed`, `resolved` |

`affected`, `fixed` and `unknown` are not CycloneDX 1.7 states. They come from imported VEX in other formats. CycloneDX's `resolved_with_pedigree` is in no bucket.

## Goals / Non-Goals

**Goals:** a scan's own VEX assessments can keep the severity gate from failing; the output makes clear what was suppressed and why; no extra API calls.

**Non-goals:** see the proposal.

## Decisions

### 1. Filter on the rows already fetched

Classify each row from `vuln_exp_status` on the list the gate already loads. No extra requests, and it works on any Workbench that returns VEX columns.

*Rejected:* the server-side `vex_status` filter on `list_vulnerabilities`. It takes one UI bucket per call, so suppression would need several calls and a subtraction. It is also newer than the VEX columns, and its buckets leave out `resolved_with_pedigree`.

### 2. Suppressing states

| State | Suppressed | Why |
|-------|------------|-----|
| `not_affected` | yes | CycloneDX: component not affected |
| `false_positive` | yes | Not specific to this component |
| `resolved` | yes | Remediated |
| `resolved_with_pedigree` | yes | Remediated, with evidence |
| `fixed` | yes | Workbench's "Fixed" bucket (imported VEX) |
| `exploitable`, `affected` | no | Confirmed impact, whatever the `response` (`will_not_fix` and `can_not_fix` included) |
| `in_triage`, `unknown` | no | Not yet decided |
| none / empty | no | No assessment |

Values are compared lower-cased and trimmed. A state outside this table is not suppressed and is logged once at debug level.

`not_affected` without a justification is still suppressed: Workbench accepts it, and the statement is the reviewer's call. The debug listing shows the missing justification.

### 3. On by default, `--ignore-vex` to opt out

VEX is honoured by default: a reviewer's `not_affected` or `resolved` in Workbench is the assessment teams expect the gate to respect. `--ignore-vex` (boolean) restores 0.13.0 counting, for pipelines that want every row to count.

An `exploitable` vulnerability is always counted, even with a `will_not_fix` or `can_not_fix` response. Accepting that risk is a decision for the CI/CD system (for example allowing the job to fail, or a per-pipeline threshold), not something the gate infers from VEX.

### 4. What is reported

- **Gate decision:** only unsuppressed rows count toward `--fail-on-vuln-severity`.
- **Breakdown:** unchanged layout for the counted rows, then one line, for example `Suppressed by VEX: 5 (not_affected 3, resolved 2)`.
- **Gate result:** `GateResult.count` is the counted rows; the message says how many were suppressed.
- **Debug:** one line per suppressed row: CVE, component, version, state, justification.
- **All suppressed:** if every row is suppressed, the gate passes with "No vulnerabilities remain after VEX".
- **No VEX data:** if no row has a `vuln_exp_status` key, log at debug level that this Workbench did not return VEX; every row counts. This is not a warning, since a scan with no VEX-capable Workbench behaves exactly as before.

### 5. `--ignore-vex` restores 0.13.0

With `--ignore-vex`, counting, output and exit codes are the same as in 0.13.0. The VEX fields are not read.

## Risks / Trade-offs

| Risk | Mitigation |
|------|------------|
| A stale `not_affected` hides a real issue after a code change | VEX is per scan; a new scan only has VEX if someone copies it (`import_vulnerability_exploitability`). Document that copying VEX between scans carries this risk |
| Teams expect the gate to match `show-results` counts | Non-goal stated in docs; the gate's output names the suppressed count |
| The default changes what fails a build in 0.14.0 | Called out in the release notes; `--ignore-vex` restores the old counts |
| Workbench adds new stored states | Unknown states are never suppressed and are logged |

## Decided

- `exploitable` always counts, whatever its response; risk acceptance belongs in the CI/CD system.
- VEX is honoured by default; `--ignore-vex` opts out.

## Open Questions

1. Do we need `--vex-suppress-states` to override the list later? Not for 0.14.0.
