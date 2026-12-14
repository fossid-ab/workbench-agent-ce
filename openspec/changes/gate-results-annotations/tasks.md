# Tasks

## 1. Open questions (against a live Workbench)

- [ ] 1.1 Find a call that lists the files behind scan policy warnings; otherwise keep rule-level policy findings
- [ ] 1.2 Check whether `scans.get_dependency_analysis_results` rows give the manifest path
- [ ] 1.3 Check whether `scans.get_results` rows carry file and component license categories; if so, use it instead of per-file lookups
- [ ] 1.4 Confirm GitHub's per-step annotation limits
- [ ] 1.5 Confirm `HEAD^1` behavior in GitLab merged results pipelines and GitHub `pull_request` / `pull_request_target` checkouts

## 2. Gate results model

- [ ] 2.1 Add `services/gate_results/model.py` (`GateResults`, `GateEntry`, `Finding`, `Location`, `TopMatch`, `Link`; `to_dict`); pin the JSON shape in `tests/unit/services/gate_results/test_model.py`
- [ ] 2.2 Add risk and blocking rules and fingerprints; cover every row of the design tables
- [ ] 2.3 Add `services/gate_results/builder.py`: findings per gate, VEX handling, `check_error` findings, sorting, bounded parallel top-match lookups (from PR #53's collector)
- [ ] 2.4 Add `WorkbenchLinks.file(path)` (from PR #53) with its tests

## 3. Annotators

- [ ] 3.1 Add `services/annotators/` registry and `auto` detection
- [ ] 3.2 GitLab annotator (CodeClimate file); tests for severity mapping, null locations, empty report, fingerprints
- [ ] 3.3 GitHub annotator (workflow commands, escaping, per-level cap, step summary); tests
- [ ] 3.4 Change scope: `change_base(env)` per annotator, shared `git diff` helper, `in_change` and `change` on the results, shared `select()` with the `outside-change` summary, fallback and path-alignment warnings; tests with a temporary git repo (merge commit, merge base, shallow clone, no git)

## 4. evaluate-gates

- [ ] 4.1 Keep rows on `GateResult.items` and set `errored` for all four gates without changing their output
- [ ] 4.2 Add `--gate-result-save-path`, `--annotate [auto|gitlab|github]`, `--annotate-path`, `--annotation-mode {all,diff}`, `--diff-base` to the parser; validate their dependencies
- [ ] 4.3 Build results, write JSON (default path when annotating), run the annotator after next steps; warnings never change the return value
- [ ] 4.4 Handler tests: failing gates still write, pre-flight failure writes nothing, no options means no extra calls, no CI detected, unwritable JSON path

## 5. Docs and validation

- [ ] 5.1 Update evaluate-gates usage docs with GitLab and GitHub pipeline examples (including `fetch-depth: 2` and `GIT_DEPTH` for diff mode); add the new modules to `openspec/README.md`
- [ ] 5.2 `pytest tests/unit tests/integration`, `pytest tests/api`, linters as in `linters.yml`
- [ ] 5.3 `npx openspec validate gate-results-annotations --type change --strict`
- [ ] 5.4 Run in a GitLab merge request and a GitHub pull request pipeline, in `all` and `diff` mode, and check the widget and annotations
