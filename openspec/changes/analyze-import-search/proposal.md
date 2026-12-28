# Proposal

> **Status: Python and Go implemented on the branch, not released.** C/C++ is not covered (see design).

## Why

`analyze` puts two answers in one scan: what the build tool resolved, and what the signature scan matched in the source. `analyze-command-coverage` lists the known gaps, but a library that is only visible in the code, such as one installed on the build machine and never declared, is not among them.

The imports are in the source. Put next to the dependency graph and the signature matches, each imported library gets a plain answer: it is managed, it is a copy in the source, or nothing explains it.

## What Changes

- `analyze` searches imports by default (`--no-import-search` turns it off). The agent reads the imports, and Toolbox names the package behind each one in a separate Toolbox run.
- After the source scan, `analyze` compares the imported libraries with the dependency graph and with the signature matches, and prints an **Imported libraries** section.
- Libraries that nothing explains are listed with the files that import them.
- The result is information only. It identifies nothing, changes no scan content and does not change the exit code.
- Python and Go are searched in every run. What counts as an import is in `analyze-python` and `analyze-go`.

## Capabilities

### New Capabilities

- `analyze-import-search`: which imports are read, how they are compared, and what is reported.

### Modified Capabilities

- `analyze-command`: the import search and its option.

## Non-goals

- Identifying files from an import.
- Adding the libraries to the report that Workbench imports.
- C and C++ headers.
- Failing a pipeline on an unexplained library. Names can differ, so it is not a known gap and `--fail-on-coverage-gap` ignores it.

## Dependencies

- `analyze-command-coverage`, for the analyzers, the report reader and the coverage report.
- **Paging in the agent's `scans.get_results` client.** It read one page of 10 rows. `show-results --show-matches` had the same limit and now lists every match.

## Impact

- New: `utilities/analyze/import_search.py`
- Changed: `handlers/analyze.py`, `utilities/toolbox_wrapper.py`, `utilities/analyze/`, `cli/parser.py`
- Docs: wiki `analyze`
