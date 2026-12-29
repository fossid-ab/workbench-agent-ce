# analyze-import-search Specification

## Purpose
Tell the user which libraries the source code imports, and whether the dependency graph or the signature scan accounts for each one.

## ADDED Requirements

### Requirement: Languages with import search
Import search SHALL cover every language whose capability defines its imports, in any run, whichever build tool is used. The output MUST name the languages that were read.

#### Scenario: Maven project with Python tools
- **WHEN** `analyze -e maven` runs on a project that has Python scripts
- **THEN** the Python imports are read, and the output says "Python and Go"

#### Scenario: Nothing to read
- **WHEN** the project has no Python or Go files
- **THEN** nothing is printed about imports

### Requirement: Files that are read
The agent SHALL read the imports itself, from the files of the source scan only, and MUST NOT follow links to folders. It SHALL ask Toolbox which package provides each imported name.

#### Scenario: Built Bazel project
- **WHEN** the tree has `bazel-out` and other links that Bazel made
- **THEN** no file behind them is read

#### Scenario: Import in an excluded folder
- **WHEN** a library is imported only in a virtual environment or a folder named with `--exclude`
- **THEN** it is not reported

### Requirement: Separate from the dependency report
Import search SHALL run in its own Toolbox run, and its libraries SHALL be printed only. The agent MUST NOT add them to the report that is imported into Workbench. Its files MUST be deleted when the command ends.

#### Scenario: Undeclared library
- **WHEN** the source imports a library that nothing accounts for
- **THEN** it is listed in the output, and the report is imported as Toolbox wrote it

### Requirement: One answer for each library
Each imported library SHALL get exactly one answer, checked in this order: **managed** when it is in the dependency graph, **copied in source** when a signature match names it, otherwise **unexplained**. Names MUST be compared by equality, without case and with `-`, `_` and `.` treated alike, and only with packages of the same language. Similar names MUST NOT count.

#### Scenario: In the graph and matched
- **WHEN** a library is in the dependency graph and files also match it
- **THEN** it is managed

#### Scenario: Copied library
- **WHEN** a library is not in the graph and the signature scan matched files to a component with its name
- **THEN** it is copied in source

#### Scenario: Similar name
- **WHEN** the source imports `yaml-tools` and the only match is a component named `yaml`
- **THEN** `yaml-tools` is unexplained

### Requirement: Imported libraries section
`analyze` SHALL print the number of libraries for each answer, and list the unexplained ones with files that import them: at most ten libraries and two files each, with counts of the rest. When the dependency list has gaps, it MUST say that unexplained libraries may be in it.

#### Scenario: Everything is explained
- **WHEN** every library is managed or copied in source
- **THEN** no file is listed

#### Scenario: Knowledge Base requests failed
- **WHEN** indirect dependencies are missing because requests failed, and a library is unexplained
- **THEN** one line says that the dependency list is incomplete

### Requirement: Incomplete comparison
When no signature scan ran, libraries that are not in the graph SHALL be reported as **not in the dependency list**, and copied in source MUST NOT be reported. With `--no-wait` the comparison SHALL be skipped with a note. A failed import search or a failed read of the matches MUST log a warning and MUST NOT fail the command.

#### Scenario: Dependencies only
- **WHEN** `analyze --dependency-analysis-only --import-search` finds a library that is not in the graph
- **THEN** it is reported as not in the dependency list

#### Scenario: Import search fails
- **WHEN** the import search run exits with an error
- **THEN** a warning is logged and the coverage report is still printed
