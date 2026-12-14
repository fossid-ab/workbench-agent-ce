# Tasks

## 1. Annotator

- [ ] 1.1 Add `services/annotators/gitlab.py` (from PR #53's renderer) and register it; tests for severity mapping, null locations, empty report, fingerprints

## 2. evaluate-gates

- [ ] 2.1 Add `--annotate [auto|<registered>]` and `--annotate-path` to the parser; validate `--annotate-path` needs `--annotate`
- [ ] 2.2 Write the JSON (default path when annotating) and run the annotator after next steps; warnings never change the return value
- [ ] 2.3 Handler tests: bare flag in GitLab CI, no CI detected, annotator error, unwritable JSON path

## 3. Docs and validation

- [ ] 3.1 GitLab pipeline example (`artifacts: when: always`, `reports: codequality`)
- [ ] 3.2 Tests, linters, `npx openspec validate gitlab-annotations --type change --strict`
- [ ] 3.3 Run in a GitLab merge request pipeline and check the Code Quality widget
