# Tasks

## 1. Fetch and render

- [x] 1.1 `ProjectsClient.get_fda_settings`
- [x] 1.2 `utilities/analyze/project_da_settings.py`: lookup-only project resolution, delta to catalog TOML, secret skipping, 0600 temp file

## 2. Toolbox

- [x] 2.1 `ToolboxWrapper.supports_project_settings` from `da --help`
- [x] 2.2 `--project-settings` before `-s` in both DA modes

## 3. Handler

- [x] 3.1 Fetch before the Toolbox run, warn on an older Toolbox, clean up in `finally`

## 4. Tests

- [x] 4.1 Unit tests for rendering, fetch outcomes, wrapper flag and handler wiring
- [x] 4.2 Manual run with Toolbox 1.8.6 on a Maven sample: project settings add the test scope; a repository `fossid-settings.toml` still wins
