# Tasks

- [ ] 1.1 Confirm `HEAD^1` behavior in GitLab merged results pipelines and GitHub `pull_request` / `pull_request_target` checkouts
- [ ] 1.2 Add `services/annotators/change.py`: `git diff` helper, `change_base(env)` per annotator, `in_change` and `change` on the results, shared `select()` with the `outside-change` summary, fallback and path-alignment warnings; tests with a temporary git repo (merge commit, merge base, shallow clone, no git)
- [ ] 1.3 Add `diff` to `--annotation-mode` and `--diff-base` with its dependency
- [ ] 1.4 GitHub step summary section for findings outside the change
- [ ] 1.5 Docs: clone depth for diff mode in both pipeline examples
- [ ] 1.6 Tests, linters, `npx openspec validate annotation-diff-mode --type change --strict`
- [ ] 1.7 Run in a GitLab merge request and a GitHub pull request in `diff` mode
