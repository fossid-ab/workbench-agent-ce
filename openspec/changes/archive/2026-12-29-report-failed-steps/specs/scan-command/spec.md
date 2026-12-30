## MODIFIED Requirements

### Requirement: Existing content handling
For an existing scan, `scan` SHALL remove all uploaded content before upload unless `--incremental-upload` is set. The content MUST be removed only after the upload is ready, so a run that cannot create its archive keeps it. A removal failure MUST be printed as a warning and MUST NOT stop the upload. A new scan MUST NOT be cleared.

#### Scenario: Incremental reuse
- **WHEN** `scan` reuses a scan with `--incremental-upload`
- **THEN** existing content is kept and the new archive is uploaded

#### Scenario: Archive cannot be created
- **WHEN** creating the archive for an existing scan fails
- **THEN** the command fails and the scan keeps its content

#### Scenario: Clear fails
- **WHEN** content removal raises for an existing scan
- **THEN** the command warns and continues with the upload
