# Tasks

## 1. Annotator

- [ ] 1.1 Add `services/annotators/gitlab.py` (from PR #53's renderer), registered in `ANNOTATORS`, with `modes = ("summary", "detailed")` and `default_paths`
- [ ] 1.2 `detailed`: one entry per finding; tests for severity mapping, null locations, empty report, fingerprints, policy findings per source
- [ ] 1.3 `summary`: one entry per gate note from `notes.gate_notes`; tests for check names, stable fingerprints, severity and that no top match is looked up

## 2. evaluate-gates

- [ ] 2.1 `--annotate`, `--annotate-path` and the handler wiring come from `github-annotations`: check `gitlab` appears as a target and `--annotate-path` reaches the annotator
- [ ] 2.2 Handler tests: bare flag in GitLab CI, `--annotate gitlab --annotate-path cq.json`, `--annotation-mode detailed`

## 3. Docs and validation

- [ ] 3.1 GitLab pipeline example (`artifacts: when: always`, `reports: codequality`)
- [ ] 3.2 Tests, linters, `npx openspec validate gitlab-annotations --type change --strict`
- [ ] 3.3 Run in a GitLab merge request pipeline and check the Code Quality widget
