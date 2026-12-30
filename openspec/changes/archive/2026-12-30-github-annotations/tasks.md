# Tasks

- [x] 1.1 Confirm GitHub's per-step annotation limits: 10 errors and 10 warnings documented; no notice limit stated
- [x] 1.2 Add `--annotate [auto|<registered>]`, `--annotation-file-path` and `--annotation-mode {summary,detailed}`; validate the last two need `--annotate` (moved here from `gitlab-annotations`)
- [x] 1.3 Write the JSON (default path when annotating) and run the annotator after it; skip lookups in `summary` mode; warnings never change the return value
- [x] 1.4 Add `gate` to findings and `summary` and `links` to gate entries: model, builder, schema, `schema.md`, example; tests
- [x] 1.5 Add annotator modes (`Annotator.modes`, `default_paths`, fallback with a warning)
- [x] 1.6 Add `services/annotators/github.py` (one command per gate, escaping, step summary, SARIF in `detailed`) and `services/annotators/sarif.py`; register GitHub; tests
- [x] 1.7 Handler tests: bare flag in GitHub Actions, named target outside CI, no CI detected, annotator error, unwritable JSON path, both modes, mode fallback
- [x] 1.8 GitHub Actions workflow examples for both modes in the evaluate-gates wiki page (published when this merges)
- [x] 1.9 Tests, linters, `npx openspec validate github-annotations --type change --strict`
- [x] 1.10 Run against a live Workbench with GitHub Actions' environment in both modes and check the commands, step summary and SARIF
- [x] 1.11 Policy warnings: one finding and annotation per source (identified files, dependencies) from the gate's counter, linking to the Identified and Dependencies tabs; no rule lookups
- [ ] 1.12 Run in a GitHub workflow and check the annotations, step summary and code scanning upload: pull request (summary, `dogfood-scan.yml`) done; push to main and `workflow_dispatch` (detailed with upload, `dogfood-scan-git.yml`) after merge
- [x] 1.13 Gate notes shared by every annotator in `summary` mode (`services/annotators/notes.py`); `run_annotator` and `resolve_annotator` in `services/annotators`; top-match lookups in `gate_results/lookups.py`
- [x] 1.14 File targets `json` and `sarif` (`services/annotators/files.py`); each target writes only its own output; `--gate-result-save-path` removed, `--annotate-path` renamed `--annotation-file-path`; the mode alone decides the lookups
