# Proposal

## Why

Workbench 2026.3.0 changed report generation in three ways that `download-reports` does not handle, and several older report options were never exposed:

- File-level notice files were produced by shinobi.jar. With the toolbox license extractor now the default, Workbench rejects them, so `--report-type ALL` and explicit `file-notices` requests count a failed report.
- SPDX (RDF) reports can leave out file-level information and keep only packages.
- CycloneDX reports can be generated as specification version 1.5, 1.6 or 1.7 (Workbench defaults to 1.5, its earlier output).

## What Changes

- Skip `file-notices` on Workbench 2026.3.0 and later: `ALL` leaves it out, and an explicit request drops it with a warning instead of calling Workbench. When nothing else is left to download, the command prints a note and succeeds.
- Add `--spdx-omit-file-info` to leave file-level information out of `spdx` reports (Workbench 2026.3.0+).
- Add `--cyclonedx-version {1.5,1.6,1.7}` for `cyclone_dx` reports (Workbench 2026.3.0+). Without it, nothing is sent and Workbench's default (1.5) applies, so existing output is unchanged.
- On older Workbench versions, which ignore both fields, `--spdx-omit-file-info` and CycloneDX 1.6/1.7 fail that report instead of producing output that does not match the request (CycloneDX 1.5 still works).
- Expose the existing report options `download-reports` did not offer, named after their report type: `--xlsx-include-dependency-details` (dependency path column), `--xlsx-abbreviated` and `--html-abbreviated` (no file paths). Each is sent only with its report type. Workbench's CycloneDX `content_type` (XML) and `based_on` (file-level identifications) are deliberately not exposed: its XML output is not valid CycloneDX XML, and CycloneDX reports describe components only.
- Replace `--include-vex` / `--no-include-vex` with `--omit-vex` (alias `--no-include-vex`). VEX stays included by default, as in Workbench; `--include-vex` is still accepted, hidden from help, so existing scripts keep working.
- Fix the abbreviated content type for scan reports: Workbench reads it from `type` for scans (and `report_content_type` for projects), so it was ignored.
- Report version gates use Workbench's full `YYYY.N.P` version form; the existing `include_vex` and `include_dep_det_info` / `aggregated-notices` gates were written as `24.3.0` / `25.1.0` and never triggered.

## Capabilities

### New Capabilities

- (none)

### Modified Capabilities

- `download-reports-command`: New and newly exposed report options, version-gated skip of `file-notices`, success when nothing is left to download.

## Non-goals

- Renaming `--include-vex`, which applies to both `xlsx` and `cyclone_dx`.
- Detecting Workbench's `webapp_use_toolbox_license_extractor` setting; the API does not expose it, so the gate is by version.
