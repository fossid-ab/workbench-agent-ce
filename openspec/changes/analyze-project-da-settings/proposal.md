# Proposal

## Why

Workbench 2026.3.0 lets a project owner set Dependency Analysis settings per project (Project Settings -> Dependency Analysis). Workbench applies them to its own DA runs, but `analyze` runs Toolbox locally and ignores them, so the same project gives different results depending on where it was analyzed.

## What Changes

- Before the Toolbox DA run, `analyze` looks up the target project (lookup only) and reads its settings with `projects.get_fda_settings`.
- When the project has saved settings, the agent writes them to a temporary `fda-settings.toml` (mode 0600) holding only the overridden values, passes it with `--project-settings`, prints `Applied Workbench project DA settings.`, and deletes it after the run.
- FDA applies `--project-settings` before the `-s` repository file, so a root `fossid-settings.toml` still wins, as in Workbench.
- Secrets come back masked from the API; they are skipped with a warning naming the keys.
- Nothing to apply (new project, no saved settings, older Workbench, fetch error, Toolbox without `--project-settings`) never fails the run; the last three log a warning.

## Capabilities

### Modified Capabilities

- `toolbox-dependency-analysis`: Workbench project DA settings forwarded to Toolbox.

## Non-goals

- Other commands (`scan`, `blind-scan`, `import-da`).
- Writing settings back to Workbench.
- Projects that only have Workbench's older flat settings file (the API does not return it; the agent warns).
- Supplying secrets; they belong in `fossid.conf` or FDA's environment variables.

## Impact

- `api/clients/projects/client.py` (`get_fda_settings`)
- New `utilities/analyze/project_da_settings.py`
- `utilities/toolbox_wrapper.py` (`supports_project_settings`, `--project-settings`)
- `handlers/analyze.py`
- Unit tests for each
