# Design

## Context

Checked with Toolbox 1.8.17 on `ProjectMix/Make-Demo-App`, in its Debian 12 image and without a KB:

| Run | Exit code | Packages | In the report |
|---|---|---|---|
| Dry run, real build, or `--make-log` | 0 | 29 | the same packages each time |
| Real build on a tree that is already built | 0 | **0** | `make_build_incomplete` (ERROR) |
| On macOS | 0 | **0** | `make_library_unresolved` for each library |
| `make` is missing, manager mode | 0 | **0** | `manager_resolution_failed` |

The report was imported into a test Workbench, and scopes and direct dependencies are right.

## User experience

```bash
workbench-agent analyze --project-name shop --scan-name main
```

| The user has | What happens |
|---|---|
| A configured tree with a Makefile | make plans the default goal. Nothing is built. |
| A Maven, Gradle or Bazel project that also has a Makefile | The other build tool is used |

| Option | When it is needed |
|---|---|
| `--make-target all` | The default goal is not what ships |
| `--make-log build.log` | CI already built the project; nothing is built twice |
| `--make-path gmake` | GNU make has another name |
| `--install` | The dry run cannot plan the build |

`--make-log` selects make by itself. It cannot be combined with the other three, because make does not run.

```text
make on this machine is not supported: Toolbox reads the Linux package database.
Run analyze on the Linux host or image that builds the project.
```

```text
The make analysis is incomplete: the build output contained no link steps.
Nothing was imported. Run `make clean` first, or pass --make-log with a verbose build log.
```

```text
No Maven, Gradle, Bazel or make build found in ./app.
This project has a configure script but no Makefile: run ./configure first to analyze it with make.
```

## Decisions

### 1. When a make report is incomplete

Stop on `make_build_incomplete`, or when there are no packages and at least one `make_library_unresolved`. An empty report with neither issue is accepted with a warning: a program that links only the C library has no packages.

There is no override flag. `--make-target`, `--make-log` and `--install` each fix a cause.

### 2. A library without a name is a gap

When make links a library that Toolbox cannot find, or that no package owns, it is third-party code or a local build of it, and nothing tracks it. Such a library is outside the project, so the signature scan does not see it either.

### 3. Object files are skipped, archives are not

A real build leaves `.o` files in the tree. They carry no licensing information of their own. A `.a` or `.so` may be a third-party binary checked in to the repository, which is what the scan should find.

### 4. No buildless make

A Makefile is not a manifest, so `--buildless -e make` has nothing to resolve. `--buildless` without `-e` still reads files such as `vcpkg.json` and `conanfile.txt`.

## Risks / Trade-offs

- **A checked-in `vendor/libfoo.a` that make links is not in the graph.** A library inside the project counts as first-party code. Only the signature scan can name it. → `analyze-coverage-gate` lists it with the binaries when it has no match.
- **`--make-log` from another machine gives wrong versions**, and nothing can detect it. → Help text and wiki say to run on the build host.
- **Third-party source copied into the tree leaves no package.** → The signature scan finds it.
- **The import is only partly proven.** → Task 1.1 comes first.
