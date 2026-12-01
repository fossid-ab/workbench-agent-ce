# Proposal

## Why

`evaluate-gates --fail-on-vuln-severity` counts every vulnerability row in the scan, including ones a reviewer has already assessed in Workbench with a VEX statement. A CVE marked `not_affected` (with a justification such as `code_not_reachable`) or `resolved` still fails the build, so teams either lower the threshold or stop using the gate. Workbench already stores these assessments per scan, in CycloneDX VEX terms, and returns them on every vulnerability row.

## What Changes

- **Behaviour change:** by default, a vulnerability whose scan-level VEX state says it does not apply is left out of the severity counts that decide `--fail-on-vuln-severity`. A new flag, `--ignore-vex`, restores today's counting.
- States that suppress: `not_affected`, `false_positive`, `resolved`, `resolved_with_pedigree`, and Workbench's imported `fixed`. States that do not: `exploitable` (whatever its response, including `will_not_fix`), `affected`, `in_triage`, `unknown`, and no VEX at all. Accepting an exploitable risk is a pipeline decision, made in the CI/CD system.
- Output shows both numbers: the counts the gate used, and how many rows VEX suppressed, by state. With `--log DEBUG`, each suppressed CVE and component is listed.
- With `--ignore-vex`, counting is exactly as in 0.13.0.
- **Fixes and clean-ups shipped with it:** a vulnerability with a null severity no longer crashes the command (it counts as `other`); a failing gate prints how many vulnerabilities are at or above the threshold, by severity (the old message was never printed); the severity breakdown is shown on passing runs too and includes `OTHER`; the summary line shows counted and VEX-suppressed totals; the unused `GateResult.link_key` field is removed.

## Capabilities

### Modified Capabilities

- `evaluate-gates-command`: the vulnerability gate can honour VEX.

## Non-goals

- Creating or editing VEX statements (`VulnerabilityService.create_vex` already exists).
- VEX in `show-results`, `download-reports` or the policy gate.
- A configurable list of suppressing states (see open questions in design.md).

## Impact

- `handlers/evaluate_gates.py` (counting, output, `GateResult` message)
- `cli/parser.py` (`--ignore-vex`)
- New `tests/unit/handlers/test_evaluate_gates.py` (the gate's counting has no unit tests today)
- Wiki: `evaluate-gates.md`
- Ships in 0.14.0 (not yet published); no version change. Release notes must call out the default: a gate that failed only on VEX-assessed vulnerabilities now passes.
