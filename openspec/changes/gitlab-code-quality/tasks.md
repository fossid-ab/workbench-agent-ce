# Tasks

## 1. GitLab component

- [x] 1.1 Add `gitlab/model.py` with `ScanFindings`, `PendingFile`, `TopMatch`, `PolicySummary`, `Link`; cover the JSON shape in `tests/unit/gitlab/test_model.py`
- [x] 1.2 Add `gitlab/collector.py` (`scan_findings` from gate results, parallel `look_up_top_matches`); cover it in `tests/unit/gitlab/test_collector.py`
- [x] 1.3 Add `gitlab/code_quality.py` (`GitLabCodeQuality`: findings, severity, links, fingerprints, write); cover it in `tests/unit/gitlab/test_code_quality.py`

## 2. evaluate-gates

- [x] 2.1 Add `--gitlab-code-quality PATH` | `--gitlab-code-quality-fast PATH` (mutually exclusive) to the `evaluate-gates` parser; reject them in `cli/validators.py` when the GitLab component is not installed; cover it in `tests/unit/cli/test_gitlab_code_quality_args.py`
- [x] 2.2 Keep the pending paths on `GateResult.items`, set `errored` on pending and policy read errors, and write the report after the summary from `handlers/evaluate_gates.py`; cover it in `tests/unit/handlers/test_evaluate_gates_gitlab.py` (both flags, failed gate, clean scan, failed read, no flag, pre-flight failure)
- [x] 2.3 Add `WorkbenchLinks.file(path)`; cover it in `tests/api/services/links/test_links_service.py`

## 3. Validation

- [x] 3.1 `pytest tests/unit tests/integration` and `pytest tests/api`
- [x] 3.2 black, isort, flake8 and mypy as in `.github/workflows/linters.yml`
- [x] 3.3 `npx openspec validate gitlab-code-quality --type change --strict`
- [x] 3.4 Run both flags against a real Workbench (26.3.0) on a merge request scan with failing gates
- [x] 3.5 Run `evaluate-gates` from a build without `workbench_agent/gitlab/`: gates work; a GitLab flag exits 2 naming the missing component
- [x] 3.6 Load the report in a GitLab merge request and check the widget
