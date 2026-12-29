# Design

## Context

Each sample in ProjectMix was built with its own tool, except Go and .NET, which are not installed on the test machine. Then the source scan was listed with `.gitignore` removed, so that only the rules decide:

| Built sample | Scanned | Left out |
|---|---|---|
| Gradle, 3 subprojects | 10 files, with the package `com.acme.build` | `.gradle`, 3 × `build`, `gradle/wrapper` |
| Python, with `.venv` and `dist` | 7 files, with the package `shipnote.build` | `.venv`, `dist` |
| Rust | 5 files, with the module `src/target` | `target` |
| Maven, npm and Python together | 9 files | `backend/target`, `web/node_modules` |
| Bazel | 13 files | The `bazel-*` links are not followed |

## Decisions

### 1. A language is data

`Language` holds the rules and no code. A rule names a folder and what must be beside it, inside it or above it. Adding a language is one entry and one line in the test table.

| Condition | Example |
|---|---|
| Beside | `target` beside `Cargo.toml` |
| Inside | any folder with `pyvenv.cfg`: a virtual environment can have any name |
| Above | `build` beside `src`, below a `settings.gradle`: a subproject without a build file |

### 2. In doubt, a folder is scanned

A folder that is scanned by mistake costs time and extra matches. A folder left out by mistake hides a component. So these are scanned:

- `dist`, `build` and `out` beside a `package.json`. They are often the published files of a copied library, which nothing else would report. Real output is nearly always in `.gitignore`.
- A `vendor` folder that no package manager wrote.
- A CMake build folder. `FetchContent` puts third-party sources there, and no manifest names them.
- Archives and shared libraries. They can be third-party binaries.

### 3. Installed packages are left out

They are in the dependency list, by name and version. Scanning them as well would report each one a second time, file by file. `node_modules` has always been treated this way.

This holds only when the manifest is analyzed. `-e maven` leaves other manifests out, and the coverage report says so.

### 4. Manifests that were not analyzed are listed

The agent looks for manifests in the files it scans. A folder with manifests that dependency analysis did not cover is a gap. Maven and Gradle read their own modules, so Java manifests are not counted when one of them ran.

### 5. Wrapper scripts are left out

`gradlew`, `gradlew.bat`, `mvnw` and `mvnw.cmd` do not ship. They are identical in thousands of projects, so a match says nothing about this one.

## Risks / Trade-offs

- **A patched copy inside an installed-packages folder is not noticed.** → The folder is named in the coverage report.
- **A new tool leaves output that no rule knows.** → `.gitignore`, `--exclude`, and a new entry here.

## Open Questions

- Should `--exclude` get a counterpart that scans a folder a rule leaves out?
