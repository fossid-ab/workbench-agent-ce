## ADDED Requirements

### Requirement: Paths inside the project
Paths in hashes that `blind-scan` generates SHALL be relative to the scanned directory before the upload, however `--path` is written. A user-supplied `.fossid` file MUST be uploaded unchanged.

#### Scenario: Absolute path
- **WHEN** `blind-scan --path /home/user/app` hashes `/home/user/app/src/main.c`
- **THEN** Workbench stores the file as `src/main.c`

#### Scenario: Supplied hash file
- **WHEN** `--path` names a `.fossid` file with absolute paths
- **THEN** the file is uploaded with those paths
