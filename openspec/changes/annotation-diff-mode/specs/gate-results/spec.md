# Spec Delta

## ADDED Requirements

### Requirement: Change recorded in results
In `diff` mode the gate results SHALL hold a `change` entry with its status (`ok`, `not_a_change_request` or `unavailable` with a reason), base, head and changed file count, and every finding SHALL have `in_change`: true when its location is a changed file, false otherwise, including a null location. Outside `diff` mode, or when no change was determined, `in_change` MUST be null.

#### Scenario: Component finding without location
- **WHEN** the change is determined and a rejected component has a null location
- **THEN** its finding has `in_change` false
