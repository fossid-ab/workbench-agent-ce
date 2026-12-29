# Design

## Context

Checked with Toolbox 1.8.17 against a test Workbench:

| Case | Result |
|---|---|
| `maven-sample-demo` | 23 packages. All are in Workbench with their scopes, also the `system` scoped jar. |
| Dependency removed, same scan again | Its packages are gone from Workbench |
| One reactor module that cannot be resolved | Toolbox exits 1 and names the module and the cause |
| No Java runtime, project with `mvnw` | Exit 1: "Ensure Maven is correctly installed and runnable". Java is not mentioned. |
| `commons-text` 99.99.99, which does not exist | Maven only warns and exits 0. The package is imported without a license. |

## User experience

```bash
workbench-agent analyze --project-name shop --scan-name main
```

| Option | When it is needed |
|---|---|
| `-e maven` | Only the Maven build, without other manifests |
| `--maven-path PATH` | Maven is not the project's wrapper and not on the `PATH` |
| `--install` | The modules must be built before Maven can resolve them |

```text
Maven could not start: './mvnw --version' failed.
Check that Java is installed and that JAVA_HOME points to it, or pass --maven-path.
```

## Decisions

### 1. The wrapper first, as today

`mvnw` is what the project tested with. On Windows `mvnw.cmd` comes first. `--maven-path` overrides both.

### 2. A failed module fails the build

This is Toolbox's default. `analyze` then reads the manifests, or stops with `--no-buildless-fallback`. A repository can set `da_pipeline_on_module_failure = warn` to continue. The failed module is then a coverage gap, because its dependencies are missing.

### 3. A Java hint, not a Java check

Checking for Java before the run would repeat what Maven does, and could be wrong for a wrapper that brings its own. The hint is added when Maven's version call fails.

## Risks / Trade-offs

- **A version that does not exist is imported.** Maven accepts it, so nothing in the build says it is wrong. With a working KB it should be reported as unresolved; this was not tested. → Task 1.4.
