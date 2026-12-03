# Tasks

## 1. Report definitions and service

- [x] 1.1 Add `REMOVED_IN_VERSION_FOR_REPORT_TYPES` (`file-notices`: 2026.3.0), `CDX_SPEC_VERSIONS`, and `include_file_info` / `cdx_spec_version` field gates
- [x] 1.2 Add `supports_file_info` (spdx) and `supports_cdx_spec_version` (cyclone_dx) capabilities
- [x] 1.3 Use full `YYYY.N.P` versions for all report gates
- [x] 1.4 `resolve_report_types`: skip removed types for `ALL` and explicit lists; `run_and_download_report` rejects them before calling Workbench
- [x] 1.5 Send `include_file_info=false` and `cdx_spec_version` only when set and supported by the type; refuse them on older servers when the output would differ

## 2. CLI and handler

- [x] 2.1 Add `--spdx-omit-file-info` and `--cyclonedx-version` to `download-reports`
- [x] 2.2 Forward them from the handler; succeed with a note when no types remain
- [x] 2.3 Show the options in the config display and report summary
- [x] 2.4 Add `--xlsx-include-dependency-details`, `--xlsx-abbreviated`, `--html-abbreviated`, forwarded only with their report type
- [x] 2.5 Send the scan content type as `type`; generate CycloneDX as JSON only (no `content_type` or `based_on`)
- [x] 2.6 Replace `--include-vex` / `--no-include-vex` with `--omit-vex` (alias `--no-include-vex`); keep `--include-vex` accepted but hidden
- [x] 2.7 Before 2024.3.0, warn about VEX only when `--omit-vex` is used; a removed report type requested for the wrong scope still fails with the scope error

## 3. Tests

- [x] 3.1 Report service tests for the removed type, both options, and version gating
- [x] 3.2 Parser and integration tests for the flags and the empty selection
- [x] 3.3 Tests for the content type field per scope, and that CycloneDX `content_type` and `based_on` are never sent
- [x] 3.4 Functional tests that generate every report type and each report option against a live Workbench, run by a dedicated `report-tests.yml` workflow; they read the read-only SDK-TEST-DND fixture project (IDENTIFIED-WITH-DA scan) instead of creating a scan
- [x] 3.5 Run the report functional tests against Workbench 2026.3.0 (pre-release server and CI). No older server was available; the older-server behaviour is covered by the unit and integration tests

## 4. Documentation

- [x] 4.1 Document report options per report type, and version requirements, on the `download-reports` wiki page
