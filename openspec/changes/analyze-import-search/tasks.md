# Tasks

Needs `analyze-command-coverage`. Verify each task with `pytest -m unit` and the tests it names.

## 1. Python and Go

- [x] 1.0 Read all pages in `scans.get_results`; test with more than one page
- [x] 1.1 Add the import search run to `toolbox_wrapper.py` with a generated settings file; tests for its arguments, cleanup and failure
- [x] 1.2 Add `utilities/analyze/import_search.py`: read the libraries and files, compare, count; unit tests for every scenario in the spec
- [x] 1.3 Add `--import-search` and the section; handler tests with and without a signature scan and with `--no-wait`
- [x] 1.4 Functional run on a Python project with one managed, one copied and one undeclared library against a real Workbench; each gets the right answer, with both signature scan types
- [ ] 1.5 Wiki: import search in `analyze`

## 2. Baseline

- [ ] 2.1 Add `analyze-import-search` to the module table in `openspec/README.md`; `openspec validate analyze-import-search --strict` passes
