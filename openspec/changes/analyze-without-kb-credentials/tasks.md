# Tasks

Blocked on the Workbench dependencies in the proposal.

## 1. Workbench (other repository)

- [ ] 1.1 API to upload `manifest-snapshot.json` to a scan and run `da snapshot import` with the project's DA settings
- [ ] 1.2 KB enrichment of packages without a license on DA import

## 2. Agent

- [ ] 2.1 Detect whether Toolbox has a usable KB host
- [ ] 2.2 `--buildless` without KB: `da snapshot generate`, upload, wait for import
- [ ] 2.3 Pipeline without KB: warn until Workbench enriches on import; then upload as today
- [ ] 2.4 Carry a repository `fossid-settings.toml` with the snapshot (after open question 2)
- [ ] 2.5 Update the `analyze` prerequisites in the wiki

## 3. Tests

- [ ] 3.1 Unit tests for detection and both no-KB paths
- [ ] 3.2 End to end against a Workbench with the new APIs: same packages and licenses as a credentialed run on maven-sample-demo and mate-common
