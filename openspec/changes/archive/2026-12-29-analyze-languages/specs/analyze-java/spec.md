# analyze-java Specification

## Purpose
Define what `analyze` does for Java, Kotlin and Scala whichever build tool is used. Maven and Gradle are in `analyze-maven` and `analyze-gradle`.

## ADDED Requirements

### Requirement: Output of every JVM build tool
The output rules of Maven, Gradle and sbt SHALL apply together, also when another build tool or none is used. For sbt, `target` beside `build.sbt`, `target` beside `src` below a `build.sbt`, and `project/target` MUST be left out.

#### Scenario: Gradle folder in a Maven project
- **WHEN** a Maven project has `android/build.gradle` and `android/build/`
- **THEN** `android/build` is left out

#### Scenario: Built sbt project
- **WHEN** a project has `build.sbt`, `target/`, `project/target/` and `core/target/` beside `core/src`
- **THEN** all three output folders are left out

### Requirement: Wrapper scripts
`mvnw`, `mvnw.cmd`, `gradlew` and `gradlew.bat` SHALL be left out of the source scan, because they do not ship and match unrelated projects.

#### Scenario: Gradle project with a wrapper
- **WHEN** a Gradle project is scanned
- **THEN** `gradlew` and `gradlew.bat` have no match in the scan

### Requirement: Jars in the source tree
Jars outside output and wrapper folders MUST be scanned, whether or not the build uses them.

#### Scenario: Jar used as a file
- **WHEN** Gradle declares `files("vendor/commons-codec-1.17.1.jar")` and the scan type is `file`
- **THEN** the jar has a match in the scan, although the dependency list does not name it
