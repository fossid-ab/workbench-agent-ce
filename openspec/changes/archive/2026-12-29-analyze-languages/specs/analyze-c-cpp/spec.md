# analyze-c-cpp Specification

## Purpose
Define what `analyze` does for C and C++ whichever build tool is used. Make is in `analyze-make` and Bazel in `analyze-bazel`.

## ADDED Requirements

### Requirement: C and C++ output
The source scan SHALL leave out `*.o` and `*.lo` files and folders named `CMakeFiles`. Archives and shared libraries MUST be scanned.

#### Scenario: Built C tree
- **WHEN** the project has `main.c`, `main.o` and `vendor/libfoo.a`
- **THEN** `main.c` and `vendor/libfoo.a` are scanned and `main.o` is left out

### Requirement: Sources downloaded by CMake
A CMake build folder MUST be scanned, apart from `CMakeFiles`, because it can hold third-party sources that no manifest names.

#### Scenario: FetchContent
- **WHEN** `out/_deps/fmt-src/fmt.cc` exists after a CMake build
- **THEN** it is scanned
