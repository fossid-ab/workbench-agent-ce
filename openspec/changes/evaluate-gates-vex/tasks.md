# Tasks

## 1. CLI

- [x] 1.1 Add `--ignore-vex` (store_true) to the `evaluate-gates` parser, with an example in its epilog
- [x] 1.2 Parser test for the flag

## 2. Gate logic

- [x] 2.1 `VEX_SUPPRESSING_STATES` constant and a row classifier in `handlers/evaluate_gates.py`
- [x] 2.2 Count only unsuppressed rows unless `--ignore-vex` is set; collect suppressed counts by state
- [x] 2.3 Report suppressed counts in the breakdown and the `GateResult` message; debug line per suppressed row
- [x] 2.4 Debug log and count every row when no row carries `vuln_exp_status`
- [x] 2.5 Count a null or missing severity as `other` instead of crashing
- [x] 2.6 Print the failure line with counts at or above the threshold; show the breakdown on passing runs
- [x] 2.7 Summary line: counted and VEX-suppressed totals (`GateResult.suppressed`); remove unused `GateResult.link_key`

## 3. Tests

- [x] 3.1 New `tests/unit/handlers/test_evaluate_gates.py`: today's behaviour (threshold, below threshold, `other`, API error) as a baseline
- [x] 3.2 Null severity, failure message, breakdown, summary line. VEX cases: each suppressing state, `exploitable` (with `will_not_fix`) / `in_triage` / none still counted, case and whitespace, all suppressed, no VEX fields, `--ignore-vex`
- [ ] 3.3 Live check against a scan with VEX rows (manual): gate result by default and with `--ignore-vex`

## 4. Docs

- [ ] 4.1 Wiki `evaluate-gates.md`: the default, `--ignore-vex`, the state table, the stale-VEX caveat
- [ ] 4.2 0.14.0 release notes: VEX is honoured by default
- [ ] 4.3 Merge the spec delta into `openspec/specs/evaluate-gates-command/spec.md` and archive this change at release
