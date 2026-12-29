# upload-and-temporary-data Specification

## Purpose
Turn a local scan target into a file Workbench can accept, and delete only temporary files and directories that Agent CE created under the system temporary directory.

## Requirements

### Requirement: Directory targets become archives
`prepare_scan_target` SHALL compress a directory into a temporary ZIP and yield that ZIP path. A file target MUST be yielded unchanged and MUST NOT be deleted when the context exits.

#### Scenario: Directory upload
- **WHEN** `scan` prepares a directory path
- **THEN** Workbench receives a ZIP and the temporary archive directory is removed after the upload attempt

#### Scenario: Archive file upload
- **WHEN** `scan` prepares an existing archive file
- **THEN** that same file path is uploaded and is not deleted afterward

### Requirement: Archive exclusions
Directory compression SHALL exclude the default development, VCS, and OS paths in `UploadArchivePrep.DEFAULT_EXCLUSIONS`, plus patterns from a top-level `.gitignore` when one exists, whose `!` exceptions MUST be honored. They MUST be compared with the path relative to the compressed directory. Callers MAY pass more names or paths, for that archive only. Callers MUST be able to read which folders were left out and why.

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

#### Scenario: Project under a build folder
- **WHEN** the project is at `/build/app`
- **THEN** the archive has the same files as for any other location

### Requirement: Temporary cleanup boundary
`cleanup_temp_path` SHALL delete a file or directory only when its path is under `tempfile.gettempdir()`. Any other path MUST be left in place and logged.

#### Scenario: User-supplied hash file
- **WHEN** cleanup is asked to remove a `.fossid` file outside the system temp directory
- **THEN** the file remains on disk

#### Scenario: Generated hash file
- **WHEN** cleanup is asked to remove a hash file created under the system temp directory
- **THEN** that file is removed and a cleanup failure is logged without replacing the original command error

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

### Requirement: Source files of analyze
For uploads and blind scans alike, `analyze` SHALL also exclude what `analyze-languages` names, and MUST NOT exclude a folder only because it is named `build`, `dist`, `out` or `target`. When no file is left to upload, it MUST raise `ValidationError` before the upload.

#### Scenario: Package named build
- **WHEN** `analyze` uploads a tree with `src/main/java/com/acme/build/Planner.java`
- **THEN** the file is in the archive

#### Scenario: Nothing to upload
- **WHEN** every file is excluded
- **THEN** `analyze` fails with a message that says no source files were left to scan
