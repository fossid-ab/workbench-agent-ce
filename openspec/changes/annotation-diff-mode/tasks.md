# Tasks

## 1. Diff mode

- [ ] 1.1 Confirm `HEAD^1` behavior in GitLab merged results pipelines and GitHub `pull_request` / `pull_request_target` checkouts
- [ ] 1.2 Add `services/annotators/change.py`: `git diff` helper, `change_base(env)` per annotator, `in_change` and `change` on the results, shared `select()` with the `outside-change` summary, fallback and path-alignment warnings; tests with a temporary git repo (merge commit, merge base, shallow clone, no git)
- [ ] 1.3 Add `diff` to `--annotation-mode` and `--diff-base` with its dependency
- [ ] 1.4 GitHub step summary section for findings outside the change
- [ ] 1.5 Docs: clone depth for diff mode in both pipeline examples
- [ ] 1.6 Tests, linters, `npx openspec validate annotation-diff-mode --type change --strict`
- [ ] 1.7 Run in a GitLab merge request and a GitHub pull request in `diff` mode

## 2. Checks carried over from the archived gate changes

These are about `summary` and `detailed` mode, which are built.

- [ ] 2.1 GitHub: run on a push to main and by `workflow_dispatch` in `detailed` mode, and check the annotations, step summary and code scanning upload
- [ ] 2.2 GitHub: check the severity and placement of dependencies in code scanning
- [ ] 2.3 GitHub: check a linked `message.text` in the review comment and the check annotation of a pull request; keep the plain URL if either shows it raw
- [ ] 2.4 GitLab: run a merge request in `detailed` mode
- [ ] 2.5 GitLab: decide with the annotator's maintainer whether findings are graded by risk. Today each one is `blocker`, because each fails the job
- [ ] 2.6 Decide whether a gate that found only components without an approval request gets a note. Today it does
- [ ] 2.7 Wiki: publish what each mode shows, and the advice to use the same `--fail-on-*` options on the default branch
