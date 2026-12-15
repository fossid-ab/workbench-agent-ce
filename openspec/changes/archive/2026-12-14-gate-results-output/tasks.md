# Tasks

## 1. Open questions (against a live Workbench; not blocking v1)

- [x] 1.1 Find a call that lists the files behind scan policy warnings: `scans.get_files_under_policy_rule`, one call per rule; `github-annotations` chose one finding per source (identified files, dependencies) from the policy counter instead
- [x] 1.2 Check whether `scans.get_dependency_analysis_results` rows give the manifest path: rarely (1 of 538 on 2026.3.1); component findings keep no location
- [x] 1.3 Check whether `scans.get_results` rows carry file and component license categories: no (10 rows, no categories); per-file lookups stay
- [x] 1.4 Confirm snippet highlight ranges line up with the checked-out file, and how often `local_file` is filled: they agree in regular scans; blind scans have neither
- [x] 1.5 Check the paths blind scans report: as given to the toolbox, less a leading `/` or `../`; normalized to repository-relative

## 2. Gate results model

- [x] 2.1 Add `services/gate_results/model.py` (`GateResults`, `GateEntry`, `Finding`, `Location`, `TopMatch`, `Link`; `to_dict`); pin the JSON shape in tests
- [x] 2.2 Add risk and blocking rules and fingerprints; cover every row of the design tables
- [x] 2.3 Add `services/gate_results/builder.py`: findings per gate, VEX handling, `check_error` findings, policy rule findings with the total fallback, sorting, bounded parallel top-match lookups (from PR #53's collector)
- [x] 2.4 Add `WorkbenchLinks.file(path)` (from PR #53) with its tests
- [x] 2.5 Add `services/gate_results/snippets.py`: snippet line ranges from highlight blocks, then `local_file` matched lines; tests including the captured 2026.1 rows
- [x] 2.6 Group vulnerability findings by severity, with VEX-suppressed counts, and approval findings by status (after the live run)
- [x] 2.7 Add `services/gate_results/paths.py`: repository-relative paths for blind scans
- [x] 2.8 Publish the JSON Schema (`gate-results.schema.json`, packaged, `load_schema()`), its field reference (`schema.md`) and an example; test builder output and the example against it
- [x] 2.9 Add what SCM annotators need, checked against GitLab, GitHub (workflow commands, Checks API, SARIF), Bitbucket, Azure DevOps, Jenkins, Gerrit and SonarQube: plain-text `summary`, `rule_id` and the `rules` catalogue, `project.url` and `scan.url`, CVE scores (CVSS, EPSS, KEV) and `max_base_score`

## 3. Annotator interface

- [x] 3.1 Add `services/annotators/` with the `Annotator` interface and an empty registry

## 4. evaluate-gates

- [x] 4.1 Keep rows on `GateResult.items` and set `errored` for all four gates without changing their output
- [x] 4.2 Add `--gate-result-save-path` to the parser
- [x] 4.3 Build and write results after next steps; a write error warns and never changes the return value
- [x] 4.4 Handler tests: failing gates still write, pre-flight failure writes nothing, no option means no extra calls, unwritable path

## 5. Docs and validation

- [x] 5.1 Document `--gate-result-save-path` in the evaluate-gates wiki page (published when this merges); add the new modules to `openspec/README.md`
- [x] 5.2 `pytest tests/unit tests/integration`, `pytest tests/api`, linters as in `linters.yml`
- [x] 5.3 `npx openspec validate gate-results-output --type change --strict`
- [x] 5.4 Run against a live Workbench (2026.3.1, regular and blind scans of `projectmix`) and check the JSON for each gate
