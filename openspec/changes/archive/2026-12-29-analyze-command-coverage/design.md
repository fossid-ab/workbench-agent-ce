# Design

> Counts, binaries (decision 6), stored packages and `--fail-on-coverage-gap` (part of decision 7) are not built. They moved to `analyze-coverage-gate`.

## Context

Checked on 2026-12-24 and 2026-12-28 with Toolbox 1.8.17 and Workbench 2026.3.2:

| Case | Result |
|---|---|
| Maven with npm, Python and a Dockerfile, default mode | Maven packages only. `express` and `requests` are missing. |
| The same with `--resolver manager` | All of them, imported completely |
| `src/main/java/com/acme/build/Planner.java` | Not uploaded. `scan` uploads it. |
| Project under a folder named `build` | Empty archive, then "Archive extraction failed" |
| Undeclared `gson-2.11.0.jar`, `analyze` (project scan) | Match type `none`, not in the graph |
| The same project with `scan` (file scan) | `full` match, `pkg:maven/com.google.code.gson/gson@2.11.0`, Apache-2.0 |
| KB answers 401 to every request | Exit 0, with nothing in the output |
| Manifests in folders such as `vendor/`, `build/` or `node_modules/` | Not analyzed, and nothing says so |

In manager mode a missing build tool does not fail the run: the KB results are used, and the report has an issue.

## Goals / Non-Goals

**Goals:** no component is lost without a word; the report is short enough to read on every run; a clean report means that nothing known was missed.

**Non-Goals:** see the proposal.

## User experience

After Toolbox finishes:

```text
Dependencies found: 212 packages
  Maven (build tool)
    compile             14 direct
  NPM (Knowledge Base)
    dependencies         9 direct
```

At the end of every run, with or without `--show-summary`:

```text
Coverage
  Manifests       4 analyzed, 1 not analyzed
  Source files    212 scanned, 2 folders skipped
  Binaries        5 found, 1 without an open source match
  Packages        212 found, 212 in Workbench, 4 without a license

Not covered:
  - tools/requirements.txt: could not be parsed

No open source match: lib/libfoo.so
  A project scan does not match single archives. --signature-scan-type file does.
Skipped: target, third_party/cache (.gitignore)
```

With nothing to list: `No known gaps.` Never "complete".

When the KB refuses the login, one line replaces hundreds:

```text
  - Knowledge Base: 46 requests failed (401 Unauthorized). Licenses and dependencies may be missing.
    Check Toolbox's access to dependency data.
```

When the build tool fails:

```text
Warning: Maven could not resolve the project: 'mvn' was not found on your PATH.
The Maven manifests were read instead, so versions can be less exact. Use --no-buildless-fallback to stop here.
```

With `--no-buildless-fallback`:

```text
Maven could not resolve the project: 'mvn' was not found on your PATH.
Nothing was imported. To read the manifests instead, leave out --no-buildless-fallback.
```

| Situation | What the user sees |
|---|---|
| `-e maven` | The user decided. The manifests left out are shown as skipped, not as a gap |
| `--dependency-analysis-only` | "Source files: not scanned", and binaries are not checked |
| `--no-wait` | Manifests and skipped folders. The rest needs results, and one line says so |
| `--exclude lib/libfoo.so` | The user decided. It is listed as skipped, not as a gap |
| Pipeline mode without `-e` (Bazel, or Toolbox older than 1.8.14) | A gap: "Manifests outside the Maven build were not checked". `-e` accepts it |

## Decisions

### 1. Manager mode, with a fallback

| User passes | Toolbox gets |
|---|---|
| nothing | `--resolver manager --managers <detected tool>` |
| `-e <tool>` | `--resolver manager -e <tool>` |
| `--buildless` | neither, as today |
| Bazel | `--pipeline -e bazel`, as today |

This closes the largest gap: whole dependency trees whose code is not in the repository, so the signature scan cannot find them either.

Manager mode continues with the KB when a build tool fails, and exits 0. `analyze` imports that result, because a dependency with an estimated version can be reviewed in Workbench and a missing one cannot. The failure is a gap, and `manager_resolution_failed` stays in the imported report. `--no-buildless-fallback` stops on it, for a CI job that must have the build tool's versions. Toolbox's own `--no-fallback` is not used: it also rejects every project with a manifest that has no build tool.

A fallback without any package stops the run, because importing an empty list would replace the results of an earlier run. make and Bazel always stop: their build files are not manifests.

Below 1.8.14, `--pipeline` is used and the report says what was not checked. When it fails, the agent runs a manifest scan itself. A timeout stops the run.

### 2. A scanned repository cannot start a build

`analyze` passes the project's own settings file to Toolbox. A file in a repository must not decide that a build runs, so `da_resolver` joins the keys that make `analyze` refuse the file. This ships before or with decision 1.

### 3. Build output is found by location

`PATH_BUILD_EXCLUDES` matches four names at any depth. Instead, each language names the folders to leave out and the build file they sit next to, such as `target` beside `pom.xml` (`analyze-languages`). This includes a build tool's wrapper, which does not ship. The rules of all languages apply to every run, so they also work with `--buildless` and in mixed projects. `build`, `dist` and `out` are no longer skipped by name. They are common package names, and `dist` often holds third-party JavaScript. Most real output is in `.gitignore` anyway.

`should_exclude_file` gets the absolute path and compares every part of it. It must get the path relative to the project. The function is shared, so `scan` is fixed too, for example for a checkout under `.vscode`.

An upload with no files stops with its own message, in place of the extraction error.

### 4. A folder is left out only when something else covers it

`node_modules` stays out of the scan, because the dependency graph names its packages. That holds only when the `package.json` next to it was analyzed. The same is true for `vendor` next to `composer.json` or `go.mod`. When it does not hold, the folder is a gap.

For `node_modules` the installed packages can be read instead: when no such folder in the project has a `package.json` next to it, `analyze` turns on `da_allow_node_modules_processing` for that run. The setting covers the whole project and is slow, so it stays off as soon as one folder has its manifest. A value in the Workbench project settings or in the local settings file wins.

Not every scanned folder is searched for manifests. The agent therefore looks for manifests in the scanned tree itself and compares them with the report. Those that are missing are one gap for each folder, with a count.

`.gitignore` is still respected. Ignored files can be secrets, so an upload keeps leaving them out. They can also be third-party code that ships, so the skipped folders are named. A blind scan covers the same files as an upload. It used to read ignored files, which in a built tree are mostly output, and the two kinds of scan gave different results. `!` exceptions in `.gitignore` are honored, so `!libs/foo.jar` brings that jar back.

### 5. `--signature-scan-type`, default `file`

`analyze` turned projectscan on and had no way to turn it off. The new option names both types. The default is now `file`, as in `scan` and `blind-scan`, because the goal is to name every third-party component.

| Input, December 2026 | file | project |
|---|---|---|
| `gson-2.11.0.jar`, `commons-codec-1.17.1.jar` | Both, exact version | Neither |
| AltoroJ 3.4 (227 files) | 10 components, with swagger, swagger-ui, jquery and handlebars | 1: AltoroJ |
| Abseil 20260817 (1,602 files) | 25 components, with the bundled cctz | 1: abseil-cpp |
| DjanGoat (231 files) | 18 components | 17 components |
| dvcsharp-api (51 files) | 2 components | 4 components |

`project` credits a copied library to the project around it, so an inventory misses the library. The price of `file` is more to review: up to 10 matches for a file (13,500 rows for Abseil against 1,573), and a slower scan (290 s against 198 s). `project` stays available for that.

`--use-projectscan` had no effect on `analyze`. It stays valid and means `project`. It is to be retired later. `scan`, `blind-scan` and the legacy `--use_projectscan` still need it, because they default to a file scan, so they get `--signature-scan-type` first.

`--jar-file-extraction` stays off. A file scan identifies the whole `gson` jar in one match; extracted, it becomes 228 matched files that name several versions.

### 6. Binaries without a match

Binaries in the source scan are found by their first bytes (ELF, Mach-O, PE, `ar`) or extension (`.jar`, `.war`, `.ear`, `.aar`, `.whl`, `.nupkg`). Those with no match are listed. They are not a gap: the KB holds open source, so a proprietary library has no match by design. The user knows which ones should be there.

Matches come from `scans.get_results`, which now reads every page. It used to return the first 10 rows of a 497-file scan.

### 7. What counts as a gap

| Listed as "Not covered", fails with `--fail-on-coverage-gap` | Shown, never fails |
|---|---|
| Manifest that failed to parse, that Toolbox did not read, or that could not be checked | Folders skipped as build output, by `.gitignore` or `--exclude`; manifests left out by `-e` |
| Dependency the build tool or KB could not resolve | Packages without a license |
| `node_modules` or `vendor` that no analyzed manifest covers | |
| KB requests that failed | Manifests resolved by the KB |
| Any other issue that Toolbox marks as an error | Other warnings, with `--log DEBUG` |
| | Binaries without an open source match |
| Package in the report that Workbench did not store | |

A license the KB does not have is a fact about the package, and most projects have some. Failing on it would make the option unusable.

Gaps that are known from the report fail the run before Workbench is touched, so a run with a bad KB login does not replace good results. The others fail it at the end, after the import, so that the results can be looked at.

Without the option the exit code does not change. *Alternative:* fail by default. It would break pipelines that pass today, most of them for gaps they had all along.

### 8. Analyzer classes, one spec each

A build tool is more than a set of flags. Each one has its own meaning of a complete report, its own output folders and its own hosts. `AnalyzeEcosystem` stays a dataclass with defaults, and gets fields for what differs: version, host check, detection check, report check, gap kinds and failure hint. A class hierarchy was planned; four analyzers did not need it:

| Step | Default |
|---|---|
| Applies | Build files at the root of `--path` |
| Can run | Required options, host and Toolbox version. All problems are reported together. |
| Request | Manager mode and the options that are set |
| Check the report | Reject a failed build tool, unless its manifests can stand in for it |
| Source scan | The whole tree, without what the languages leave out |

The handler runs the steps and knows no build tool by name. The buildless checks read each analyzer's options in place of the fixed `_PIPELINE_ONLY_FLAGS` list.

Specs follow both. A build tool spec says how dependencies are resolved: Java has Maven and Gradle, C/C++ has make and Bazel, and `-e` names a build tool. A language spec says what its source tree looks like, whichever build tool runs: output, installed packages and import search. See `analyze-languages`.

### 9. A small report reader

`utilities/analyze/report.py` turns `analyzer-result.json` into packages, scopes and issues (kind, severity, message, source). Nothing else reads the JSON. Unknown kinds are kept. A missing `issues` key is normal, because `da_include_errors_in_report = 0` removes it; the report then says that Toolbox issues were not available.

## Risks / Trade-offs

- **More to read and more dependencies**, such as the apt packages of a Dockerfile. In `Make-Demo-App` that is the compiler and other build tools, which do not ship. → Each graph is named, and `-e` limits the run.
- **Larger uploads** where output is not ignored and has no rule. → `--exclude`, and the report counts the files.
- **With the default, committed open source jars are still missed.** → The coverage report lists them and names the option that finds them.
- **The project's own build products are listed as binaries** when they are in the tree and not ignored. → Information only.
- **A CPE that is missing in Workbench is not reported.** Healthy scans have many, so it does not show that vulnerabilities were missed.

## Open Questions

- **Should `scan` and `blind-scan` get `--signature-scan-type` too?** They have `--use-projectscan` and default to a file scan. One name everywhere would be easier to explain.

## Migration Plan

No option is removed. The signature scan type does not change. The release notes name three changes first: manifests outside the Maven build are analyzed unless `-e maven` is passed; folders named `build`, `dist` and `out` are scanned; `analyze` reads the manifests when Maven or Gradle fails, where it stopped before, unless `--no-buildless-fallback` is passed.
