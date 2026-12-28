# Spec Delta

## ADDED Requirements

### Requirement: Paths in a blind scan
`analyze --blind-scan` SHALL send file paths relative to the project, never the path of the temporary folder that was hashed.

#### Scenario: Blind scan of a project tree
- **WHEN** `analyze --blind-scan` hashes `src/App.java`
- **THEN** the file is `src/App.java` in Workbench, as after an upload

### Requirement: Broken archives
`analyze` SHALL leave files out of the upload that have the name of an archive but cannot be read as one, because Workbench stops the whole scan when it cannot extract an archive. The coverage report MUST name them. With `--disable-recursive-extraction` they SHALL be uploaded.

#### Scenario: Test data
- **WHEN** the tree has a text file named `image.tar`
- **THEN** the scan runs, and the coverage report lists the file under broken archives

## MODIFIED Requirements

### Requirement: Archive exclusions
Directory compression SHALL exclude the default development, VCS, and OS paths in `UploadArchivePrep.DEFAULT_EXCLUSIONS`, plus patterns from a top-level `.gitignore` when one exists, whose `!` exceptions MUST be honored. Exclusions MUST be compared with the path relative to the compressed directory, never with the folders above it. Callers MAY pass additional exclusion names or paths. Extra exclusions MUST be honored for that archive only. `analyze` SHALL also exclude what `analyze-languages` names, for uploads and blind scans alike, and MUST NOT exclude a folder only because it is named `build`, `dist`, `out` or `target`. Callers MUST be able to read which folders were left out and why. When `analyze` has no file to upload, it MUST raise `ValidationError` before the upload.

#### Scenario: Gitignored file
- **WHEN** a directory contains a file matched by its `.gitignore`
- **THEN** that file is omitted from the ZIP

#### Scenario: Gitignored folder at the root
- **WHEN** `.gitignore` has `/build` and the tree has `build/` and `src/com/acme/build/`
- **THEN** only the `build/` at the root is omitted

#### Scenario: Gitignore exception
- **WHEN** `.gitignore` has `*.jar` and `!libs/foo.jar`
- **THEN** `libs/foo.jar` is in the archive and other jars are not

#### Scenario: Analyze path exclusions
- **WHEN** `analyze` uploads a tree with `target` next to `pom.xml`
- **THEN** the archive leaves out `target` and names supplied with `--exclude`

#### Scenario: Package named build
- **WHEN** `analyze` uploads a tree with `src/main/java/com/acme/build/Planner.java`
- **THEN** the file is in the archive

#### Scenario: Project under a build folder
- **WHEN** the project is at `/build/app`
- **THEN** the archive has the same files as for any other location

#### Scenario: Nothing to upload
- **WHEN** every file is excluded
- **THEN** `analyze` fails with a message that says no source files were left to scan
