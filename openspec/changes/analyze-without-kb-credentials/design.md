## Context

`analyze` runs FossID Toolbox's dependency analysis (FDAR) on the agent's machine and imports `analyzer-result.json` into a Workbench scan (`scans.run_dependency_analysis` with `import_only=1`). FDAR needs the KB for two different things:

1. **Resolution** (static mode only): transitive dependencies and version ranges come from the KB's managed-data endpoints (`resolver/locker.rs`).
2. **Enrichment** (both modes): licenses, homepages, CPEs and KB status per package (`component/component_info.rs`, `pipeline/builder.rs`).

Pipeline mode needs only (2), because the build tool resolves the tree. With no KB host, FDAR skips enrichment and logs it at debug level; the graph is complete.

FDAR already splits static mode into two steps:

```
build machine (no KB)                     Workbench (has KB)
─────────────────────                     ──────────────────
da snapshot generate -i <path> -o <dir>
  → manifest-snapshot.json  ── upload ──▶ da snapshot import -i <file> -o <dir>
                                            → analyzer-result.json → DA import
```

`manifest-snapshot.json` holds, per manifest: path, ecosystem, direct dependencies by scope, properties, parent POM coordinates (`parent_credentials`, despite its name: group, artifact, version, relative path), lock-file content, and the raw manifest content unless `--no-content` is passed (which disables `--reparse` on import).

## Goals / Non-Goals

**Goals:** no KB secret on the agent; the same result as a credentialed run; credentialed runs keep working unchanged.

**Non-goals:** see the proposal.

## Decisions

### 1. Detect, don't flag

The agent decides from whether Toolbox has a usable KB host (`fossid-toolbox ping` or `capabilities`), not from a new flag. A flag to force the no-KB path is useful for testing (`--da-without-kb`), but not required for users.

### 2. Static mode: snapshot upload

Without KB credentials, `--buildless` runs `da snapshot generate` (with content, so Workbench can `--reparse` with its own FDAR version) and uploads the snapshot. Workbench runs `da snapshot import` with the project's DA settings (`--project-settings`), so project settings apply server-side instead of on the agent.

A repository `fossid-settings.toml` is still applied: FDAR auto-detects it during `snapshot import` only if the code is present, which it is not on Workbench. The agent must therefore carry it with the snapshot (open question 2).

### 3. Pipeline mode: upload the unenriched report

Without KB credentials, pipeline mode runs as today and uploads `analyzer-result.json`. Workbench enriches packages that have no license on import. Until Workbench does that, the agent warns that licenses will be missing rather than silently importing.

### 4. Credentialed runs unchanged

With KB credentials the agent keeps running the full analysis locally. That stays the fastest path and works with Workbench versions that lack the new APIs.

## Risks / Trade-offs

| Risk | Mitigation |
|------|------------|
| Workbench's FDAR version differs from the agent's Toolbox | Snapshot with content and `--reparse` on import, so parsing happens on the server's version |
| Raw manifest content leaves the build machine | It already does in the upload path of the first-party KB scan; `--no-content` stays available |
| Snapshot uploads to an older Workbench | Detect the API; fall back to today's behaviour with a clear message |
| Pipeline reports import without licenses until Workbench enriches | Warn on the agent; do not make the no-KB path the default for pipeline until Workbench ships enrichment |

## Open Questions

1. Should Workbench enrich imported pipeline reports in PHP, or run an FDAR "enrich this report" mode?
2. How does a repository `fossid-settings.toml` reach `snapshot import` on Workbench: embedded in the snapshot, or uploaded next to it?
3. Should snapshot import run as a new scan step, or as a variant of `run_dependency_analysis`?
