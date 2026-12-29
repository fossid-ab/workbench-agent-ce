# Design

## Context

Run on `ProjectMix/Gradle-Demo-App` with Gradle 8.10.2 and Toolbox 1.8.17: the 6 packages of all three subprojects are found, including those of a subproject that has no build file. `--gradle-project :lib` gives 1. Toolbox has had the options since 1.7.11.

## User experience

```bash
workbench-agent analyze --project-name shop --scan-name main
```

| Option | When it is needed |
|---|---|
| `--gradle-project :app,:lib` | Only some subprojects ship |
| `--gradle-path PATH` | Gradle is not the project's wrapper and not on the `PATH` |
| `-e gradle` | Only the Gradle build, without other manifests |

With `--gradle-project`:

```text
Dependencies: subprojects :app, :lib
The source scan covers all of --path. Use --exclude to leave folders out.
```

## Decisions

### 1. The wrapper first

As for Maven: `gradlew`, on Windows `gradlew.bat` first, then `gradle` on the `PATH`.

### 2. `build` is skipped only next to a Gradle build file

`build` is Gradle's output folder and also a common package name. The location tells them apart.

A subproject can be configured by its parent and have no build file. Its `build` is recognised by the `src` next to it and the settings file above it.

### 3. The wrapper jar is left out

Nearly every Gradle repository has `gradle-wrapper.jar`. It does not ship, so it would only add a component that is not in the application. Only `gradle/wrapper` is left out, because the `gradle` folder can hold other files.

### 4. `--gradle-project` limits dependencies, not sources

A subproject path is not always a folder path, so the agent does not guess which folders belong to it. It says so.

## Risks / Trade-offs

- **Every configuration is in the graph**, also those of tests. → `analyze` applies the test and build scope settings before the import, and prints how many packages it left out.
- **A subproject that fails can be missed.** A dependency that Gradle cannot resolve is listed as a gap (checked with a version that does not exist). A whole subproject that fails was not tested. → `analyze-coverage-gate`, task 2.1.
