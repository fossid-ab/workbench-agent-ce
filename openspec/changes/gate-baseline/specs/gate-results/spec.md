# Spec Delta

## ADDED Requirements

### Requirement: Baseline in the results
With `--baseline-scan` the gate results SHALL hold a `baseline` entry with the name and code of the scan and whether it was used, with the reason when it was not. Each gate entry SHALL count the known problems apart from the new ones, and its summary SHALL give both. Known problems MUST NOT have findings. Without the option `baseline` MUST be null.

#### Scenario: Known and new
- **WHEN** a gate has one new problem and two known ones
- **THEN** its entry counts one new and two known, and the findings have only the new one
