# Spec Delta

## ADDED Requirements

### Requirement: Linked libraries in the project
A library inside the project SHALL be left to the source scan. When it has no signature match it MUST be listed with the binaries.

#### Scenario: Checked-in archive
- **WHEN** make links `vendor/libfoo.a` and the signature scan has no match for it
- **THEN** it is listed as having no open source match
