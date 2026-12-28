# Spec Delta

## Purpose
Define how `analyze` handles a Bazel workspace. General behavior is in `analyze-command` and `analyze-ecosystems-and-first-party`.

## ADDED Requirements

### Requirement: Bazel workspace
Bazel MUST be detected by `MODULE.bazel`, `WORKSPACE.bazel` or `WORKSPACE`, and MUST require `--bazel-target`. It SHALL use Toolbox pipeline mode. `--install` SHALL have no effect.

#### Scenario: Target is missing
- **WHEN** `analyze -e bazel` is run without `--bazel-target`
- **THEN** validation raises `ValidationError` before Toolbox starts

### Requirement: Bazel options
`analyze` SHALL accept `--bazel-path`, and `--bazel-mode` with `BZLMOD` or `WORKSPACE` in any case. Without them Toolbox MUST find Bazel and the mode by itself.

#### Scenario: Unknown mode
- **WHEN** `--bazel-mode other` is passed
- **THEN** the command fails before Toolbox starts and names both valid modes

### Requirement: Sources of the target
Bazel SHALL use the sidecar first-party strategy, so the source scan covers only the files Toolbox lists for the target. The coverage report MUST name the target next to the number of scanned files.

#### Scenario: Files outside the target
- **WHEN** the workspace has files that `//myapp:app` does not use
- **THEN** they are not scanned, and the report says the files were listed by `//myapp:app`

### Requirement: Manifests outside the Bazel build
Without `--ecosystem`, the coverage report SHALL have a gap that says manifests outside the Bazel build were not checked. With `-e bazel` it MUST be shown and not be a gap.

#### Scenario: Detected workspace
- **WHEN** `analyze --bazel-target //myapp:app` runs without `-e`
- **THEN** the report lists the gap and says that `-e bazel` accepts it
