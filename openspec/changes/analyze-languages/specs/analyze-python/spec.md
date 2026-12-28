# analyze-python Specification

## Purpose
Define what `analyze` does for Python. The Knowledge Base resolves its manifests, so there is no build tool capability for it.

## ADDED Requirements

### Requirement: Python environments
A folder that has `pyvenv.cfg` or `conda-meta` SHALL be left out whatever its name is, as SHALL `.tox`, `.nox` and `.eggs`.

#### Scenario: Environment with its own name
- **WHEN** the project has `myenv/pyvenv.cfg`
- **THEN** `myenv` is left out

### Requirement: Python output
Beside `pyproject.toml`, `setup.py` or `setup.cfg`, `dist` SHALL be left out when it has a wheel or source archive, and `build` when it has what setuptools writes. `*.egg-info` and tool caches SHALL be left out. A package named `build` MUST be scanned.

#### Scenario: Package named build
- **WHEN** the project has `pyproject.toml` and `build/__init__.py`
- **THEN** `build` is scanned

#### Scenario: Built project
- **WHEN** the project has `dist/app-1.0-py3-none-any.whl` and `build/lib/`
- **THEN** both folders are left out

### Requirement: Python imports
Import search SHALL cover `.py` files, including imports inside functions. Text in strings and comments, the standard library, including modules that newer versions removed, and relative imports MUST NOT count. A file that the running Python cannot parse SHALL be read line by line.

#### Scenario: Import in a docstring
- **WHEN** a docstring has the line `from lib import thing`
- **THEN** `lib` is not reported

#### Scenario: Name that differs from the package
- **WHEN** the source has `import yaml` and nothing declares it
- **THEN** `PyYAML` is reported

### Requirement: Modules of the project
An import that resolves to a module of the project MUST NOT be reported as undeclared. When the signature scan matches that module to a component of the same name, it SHALL be reported as copied in source.

#### Scenario: Copied library
- **WHEN** `src/six.py` is imported as `six` and the scan matches the file to `six`
- **THEN** `six` is copied in source

#### Scenario: Own package
- **WHEN** the project's package `app` is imported
- **THEN** it is not reported
