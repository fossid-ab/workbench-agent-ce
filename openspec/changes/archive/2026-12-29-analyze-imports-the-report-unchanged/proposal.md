## Why

`analyze` removed packages from Gradle reports before the import, to apply the test and build scope settings itself. Which dependencies are in a report is up to FDA and its settings. A second implementation in the agent can disagree with it, and Workbench then shows something else than Toolbox found.

One gap was also wrong: when only one of a Maven and a Gradle build failed, manifests that the other build had read were listed as not analyzed.

## What Changes

- The report is imported as Toolbox wrote it, for every build tool.
- After a failed build, only the manifests of that build count as read by the Knowledge Base.
- A failed make build names the next step.
- The specs say what an older Toolbox cannot do, and that `analyze` may write a project settings file of its own.

## Impact

- When Gradle resolves the project, Toolbox reports test and annotation processor configurations whatever the scope settings are. These packages are now in Workbench, under scopes such as `testRuntimeClasspath`. Settings that turn them off have an effect when the manifests are read, with `--buildless` or after a failed build.
- Specs: `analyze-command`, `analyze-gradle`, `toolbox-dependency-analysis`.

## Non-goals

- An `analyze` option for scopes.
- Scope settings for resolved Gradle builds, which belong in FDA.
