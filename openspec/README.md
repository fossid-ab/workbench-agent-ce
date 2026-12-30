# OpenSpec for Workbench Agent CE

OpenSpec is the collaboration surface for Workbench Agent CE behavior. Humans and agents use it to agree on what a command, service, or utility does before changing code.

## Scope

In scope:

- `src/workbench_agent/handlers/`
- `src/workbench_agent/services/`
- `src/workbench_agent/utilities/`
- the CLI dispatch and error behavior those modules depend on

Out of scope:

- `src/workbench_agent/api/` request and response schemas
- the future `workbench-sdk` package split

API wire contracts stay in `src/workbench_agent/api/clients/*/schema.md` and `tests/api/`. A CE spec may name the client operation a handler calls, but it does not duplicate field-level server contracts.

## Layout

```text
openspec/
  config.yaml                         # schema and project context
  specs/<capability>/spec.md          # current baseline behavior
  changes/<change-name>/              # an active proposal
    proposal.md
    design.md
    tasks.md
    specs/<capability>/spec.md        # delta only
  changes/archive/YYYY-MM-DD-<name>/  # completed proposals
```

Command capabilities use the directory name `<command>-command`, for example `scan-command`. Shared capabilities describe behavior used by more than one command, such as `scan-execution-workflow`. A command spec references a shared capability instead of copying it.

| Module | Spec |
| --- | --- |
| `handlers/scan.py` | `scan-command` |
| `handlers/scan_git.py` | `scan-git-command` |
| `handlers/blind_scan.py` | `blind-scan-command` |
| `handlers/analyze.py` | `analyze-command` |
| `handlers/quick_scan.py` | `quick-scan-command` |
| `handlers/import_da.py` | `import-da-command` |
| `handlers/import_sbom.py` | `import-sbom-command` |
| `handlers/show_results.py` | `show-results-command` |
| `handlers/download_reports.py` | `download-reports-command` |
| `handlers/evaluate_gates.py` | `evaluate-gates-command` |
| `handlers/delete_scan.py` | `delete-scan-command` |
| `services/resolver_service.py`, `services/types.py`, `utilities/resolve_project_scan.py` | `target-resolution-and-scan-reuse` |
| `utilities/prepare_scan.py` | `target-resolution-and-scan-reuse`, `preflight-and-status-waiting` |
| `utilities/pre_flight_checks.py` | `preflight-and-status-waiting` |
| `utilities/scan_workflows.py`, `utilities/resolve_id_reuse.py`, `utilities/post_scan_summary.py` | `scan-execution-workflow` |
| `utilities/upload_data_prep.py` | `upload-and-temporary-data` |
| `utilities/scan_content.py` | `scan-command`, `blind-scan-command`, `analyze-command` |
| `utilities/source_hashes.py` | `toolbox-hash-generation`, `blind-scan-command`, `upload-and-temporary-data` |
| `utilities/import_file.py` | `import-da-command`, `import-sbom-command`, `analyze-command` |
| `utilities/toolbox_wrapper.py` | `toolbox-runtime`, `toolbox-hash-generation`, `toolbox-dependency-analysis` |
| `utilities/analyze/registry.py`, `utilities/analyze/builds.py`, `utilities/analyze/first_party.py`, `utilities/analyze/source_scan.py`, `utilities/analyze/summary.py` | `analyze-ecosystems-and-first-party` |
| `utilities/analyze/ecosystems/` | `analyze-maven`, `analyze-gradle`, `analyze-bazel`, `analyze-make` |
| `utilities/analyze/languages/` | `analyze-languages`, `analyze-java`, `analyze-javascript`, `analyze-python`, `analyze-go`, `analyze-c-cpp` |
| `utilities/analyze/import_search.py` | `analyze-import-search` |
| `utilities/analyze/dependencies.py`, `utilities/analyze/project_da_settings.py`, `utilities/analyze/coverage.py`, `utilities/analyze/report.py` | `analyze-command`, `toolbox-dependency-analysis` |
| `utilities/sbom_validator.py`, `utilities/result_utilities.py`, `utilities/vulnerability_display.py`, `utilities/post_import_summary.py`, `utilities/post_report_summary.py` | `report-validation-and-results` |
| `utilities/error_handling.py`, `utilities/interrupts.py`, `utilities/redaction.py`, `utilities/section.py` | `handler-errors-and-redaction` |
| `services/gates/pending.py`, `services/gates/snippets.py` | `gate-pending` |
| `services/gates/policy.py` | `gate-policy` |
| `services/gates/vulnerabilities.py` | `gate-vulnerabilities` |
| `services/gates/approvals.py` | `gate-approvals` |
| `services/gates/` (the other modules), `services/gate_results/` | `gate-results` |
| `services/annotators/console.py` | `evaluate-gates-command` |
| `services/annotators/github.py` | `scm-annotation-github` |
| `services/annotators/gitlab.py` | `scm-annotation-gitlab` |
| `services/annotators/sarif.py` | `scm-annotation-sarif` |
| `services/annotators/` (the other modules) | `scm-annotations` |

`utilities/config_display.py` is startup output owned by `main.py`, not a command handler. It stays outside the handler capability set.

## Baseline and changes

`openspec/specs/` describes the product as it is. Do not edit a baseline spec directly for new work.

An active change lives in `openspec/changes/<change-name>/`. Its spec files contain only the delta: added, modified, removed, or renamed requirements. Archiving a change moves that directory to `openspec/changes/archive/` and syncs accepted deltas into the baseline.

## Local CLI

OpenSpec is pinned as a private dev dependency in the repository root `package.json`. From the repository root:

```bash
npm install
npx openspec --help
npm run openspec:validate
```

`npm run openspec:validate` checks every baseline spec and active change in strict mode.

## Working on a command

1. Read `openspec/specs/<command>-command/spec.md` and the shared specs it names.
2. Propose a change with `/opsx-propose` or `npx openspec new change "<kebab-name>"`.
3. Add the delta under `openspec/changes/<change-name>/specs/<capability>/spec.md`.
4. Implement with `/opsx-apply`.
5. Archive with `/opsx-archive` after the tasks and tests pass.

Cursor workflow guidance lives in `.cursor/commands/opsx-*.md` and `.cursor/skills/openspec-*/SKILL.md`.
