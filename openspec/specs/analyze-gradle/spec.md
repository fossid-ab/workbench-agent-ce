# analyze-gradle Specification

## Purpose
Define how `analyze` handles a Gradle project. General behavior is in `analyze-command` and `analyze-ecosystems-and-first-party`.

## Requirements

### Requirement: Gradle project
Gradle MUST be detected by `build.gradle`, `build.gradle.kts`, `settings.gradle` or `settings.gradle.kts`, need no other option, and use the path first-party strategy. All subprojects SHALL be analyzed unless `--gradle-project` is set.

#### Scenario: Kotlin settings only
- **WHEN** `analyze` runs without `-e` in a directory with only `settings.gradle.kts`
- **THEN** the Gradle analyzer is used

### Requirement: Gradle executable
Without `--gradle-path`, `analyze` SHALL use the wrapper in the project directory when there is one, and `gradle` on the `PATH` otherwise. On Windows it MUST look for `gradlew.bat` before `gradlew`.

#### Scenario: Wrapper present
- **WHEN** the project has `gradlew` and `--gradle-path` is not set
- **THEN** Toolbox is asked to run `./gradlew`

### Requirement: Gradle subprojects
`--gradle-project` SHALL limit the dependency analysis to the listed subprojects. When a source scan follows, `analyze` MUST say that it still covers all of `--path`.

#### Scenario: Two subprojects
- **WHEN** `--gradle-project :app,:lib` is passed
- **THEN** Toolbox is asked for those two and the user is told what the source scan covers

### Requirement: Gradle output
The source scan SHALL skip `.gradle`, `build` and `gradle/wrapper` next to a Gradle build file, and `build` next to `src` below a Gradle settings file. Any other folder named `build` MUST be scanned.

#### Scenario: Output and a package named build
- **WHEN** the project has `app/build.gradle`, `app/build/` and `app/src/main/java/com/acme/build/`
- **THEN** `app/build` is skipped and the package is scanned

#### Scenario: Subproject without a build file
- **WHEN** `settings.gradle.kts` includes `tools`, which has only `src` and `build`
- **THEN** `tools/build` is skipped

#### Scenario: Wrapper jar
- **WHEN** the project has `gradle/wrapper/gradle-wrapper.jar` and `gradle/libs/foo.jar`
- **THEN** the wrapper is skipped and `foo.jar` is scanned

### Requirement: Gradle configurations that do not ship
Toolbox reports every configuration of a Gradle build. `analyze` SHALL remove packages that only test or annotation processor configurations use, before the import. A configuration is one of these when a camelCase word of its name is `test`, `tests`, `ksp` or `kapt`, or its name has the words `annotation processor`. Each group MUST be kept when the FDA settings turn on test or build dependencies for Java or for all languages.

#### Scenario: Test library
- **WHEN** only `testImplementation` has `junit`
- **THEN** `junit` and the packages only it needs are not imported

#### Scenario: Shared library
- **WHEN** `testRuntimeClasspath` and `runtimeClasspath` both have `gson`
- **THEN** `gson` is imported

#### Scenario: Similar name
- **WHEN** a configuration is named `latestImplementation`
- **THEN** its packages are imported
