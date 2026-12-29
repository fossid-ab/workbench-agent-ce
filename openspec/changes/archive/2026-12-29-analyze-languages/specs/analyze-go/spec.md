# analyze-go Specification

## Purpose
Define what `analyze` does for Go. The Knowledge Base resolves `go.mod`, so there is no build tool capability for it.

## ADDED Requirements

### Requirement: Vendored Go modules
`vendor` SHALL be left out when it is beside `go.mod` and has `modules.txt`, which `go mod vendor` writes. Any other `vendor` folder MUST be scanned.

#### Scenario: Copied by hand
- **WHEN** `go.mod` and `vendor/libx/x.go` exist and `vendor/modules.txt` does not
- **THEN** `vendor/libx/x.go` is scanned

### Requirement: Go imports
Import search SHALL cover `.go` files, whatever build tags they have. The standard library and packages of a module that a `go.mod` in the tree defines MUST NOT be reported.

#### Scenario: Package of the project
- **WHEN** `go.mod` defines `example.com/demo` and the source imports `example.com/demo/internal/build`
- **THEN** it is not reported

#### Scenario: Import behind a build tag
- **WHEN** a file tagged `tools` imports `github.com/pkg/errors` and `go.mod` does not list it
- **THEN** it is reported

### Requirement: Go names
A module in the dependency list SHALL account for every package below its path. A signature match SHALL count only when both its author and its name are at the end of the module path.

#### Scenario: Package below a module
- **WHEN** `golang.org/x/net` is a dependency and the source imports `golang.org/x/net/html`
- **THEN** it is managed

#### Scenario: Same name, another author
- **WHEN** the source imports `github.com/pkg/errors` and a match names `errors` by another author
- **THEN** the match does not count
