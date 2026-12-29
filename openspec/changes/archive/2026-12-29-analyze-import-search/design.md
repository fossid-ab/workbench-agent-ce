# Design

## Context

`analyze` knows two things: what the build tools and manifests declare, and what the signature scan matched. A library that is only imported is in neither.

- Copied libraries are recognised by their signature matches, so the answers depend on `--signature-scan-type`.
- An import does not state a version.

Signature matches come from `scans.get_results`: local path, component name, version and match type. On Workbench 2026.3.2 the agent's client got 10 rows for a scan of 497 files. The API has `page` and `records_per_page`, which the client does not send. Without them most copies would be called unexplained.

## Goals / Non-Goals

**Goals:** one flag; an answer per library, not per file; no guess shown as a fact.

**Non-Goals:** see the proposal.

## User experience

```bash
workbench-agent analyze --project-name shop --scan-name main
```

```text
Imported libraries: 14
  Managed          11   in the dependency graph
  Copied in source  2   matched by the signature scan
  Unexplained       1   not in the graph, no match

Unexplained:
  - pyyaml   svc/app.py, svc/config.py (+3 more)
```

- Only what needs attention is listed: unexplained libraries, up to ten, with up to two files each. `--log DEBUG` lists all.
- "Unexplained" is the word because the cause is not known. It can be an undeclared dependency, a system library, or a name that differs from the package.
- With nothing unexplained, the section ends after the three counts.
- The section comes right before the coverage report, which ends every run. It is separate from the dependency result, so the two package counts are not mixed up.

| Situation | What the user sees |
|---|---|
| The project has no Python or Go files | One line says so, and names the languages |
| `--dependency-analysis-only` | Managed and "Not in the graph". No signature scan ran, so copies are unknown |
| `--no-wait` | A note that the comparison was skipped |
| The import search fails | A warning. The analysis continues |

## Decisions

### 1. The agent reads the imports, Toolbox names the packages

The comparison needs the imports of exactly the files that are scanned, so the agent reads the imports from the files it scans: Python with Python's own parser, Go from its import blocks. The rules for output and installed packages then apply without extra work.

The name in the code is not always the package: `yaml` is `PyYAML`. The agent asks Toolbox which package provides each imported name, in a separate local run. The result is deleted.

### 1b. The agent does not merge reports

Toolbox writes the report that Workbench imports, and the agent does not add to it. Unexplained libraries are in the output only.

### 2. The graph is compared first, then the matches

A library in the graph is managed, even when files also match it. Only the others are looked up in the signature matches. A match counts when a component name equals the imported library's name.

### 3. Names are compared strictly

Names are compared without case and with `-`, `_` and `.` treated alike. Python uses the package name that Toolbox gives for the import. Go uses the longest module path that starts the import. No similarity scoring: a wrong "Managed" hides a problem, and a wrong "Unexplained" only costs a look.

### 4. C/C++ is not searched

An `#include` names a header, not a library: `curl/curl.h` belongs to the package `libcurl4-openssl-dev`. The section names the languages it covers, so that a C project does not look checked.

### 5. Every run searches the same languages

An earlier version of this design tied languages to the build tool and made `-e maven --import-search` an error. A Maven project with Python tools is a normal case, so the languages do not depend on `-e`.

### 6. On by default

It reads the source files and starts one local Toolbox run, only when the project has Python or Go files. Nobody finds an option that they do not know, and a missing library is what the inventory is for. The search never fails the command.

## Risks / Trade-offs

- **Import names differ from component names**, most of all in signature matches, which often name a repository. → Strict matching and the word "Unexplained".
- **Vendored code has imports of its own**, which would be listed as the project's. → Path exclusions apply: an import seen only in excluded folders is dropped.
- **`get_results` can be large.** → Read page by page, 500 rows each.

## Open Questions

- Should the result also be written as JSON, as `evaluate-gates` does? Useful for automation; nothing here prevents it.
