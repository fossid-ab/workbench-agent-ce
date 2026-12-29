# Design

## Context

This spec was written from the agent's code and its tests. No Bazel project was run for it.

- `--bazel-target` is required. Toolbox analyzes what the target depends on.
- Toolbox writes the target's own source files with `--emit-source-files`. The agent stages and scans only those.
- The source list is only available with `--pipeline`.

## User experience

```bash
workbench-agent analyze --bazel-target //myapp:app --project-name shop --scan-name main
```

| Option | When it is needed |
|---|---|
| `--bazel-target TARGET` | Always |
| `--bazel-path PATH` | Bazel is not on the `PATH` |
| `--bazel-mode BZLMOD` or `WORKSPACE` | The mode is not detected correctly |

```text
Coverage
  Source files    48 scanned, listed by //myapp:app
```

## Decisions

### 1. The target decides, also for coverage

A user who names a target wants what ships in it. Files outside it are not a gap, but the report says what the number means, so that nobody reads it as the whole repository.

### 2. Bazel stays on `--pipeline`

The agent needs the source list, so Bazel does not use manager mode. Manifests outside the build are not analyzed in this mode, which is why they are a gap here.

`--install` has no effect, because Bazel builds what it needs.

## Risks / Trade-offs

- **Third-party binaries that a target imports may not be in the source list.** They would be neither scanned nor counted. → Task 1.1 checks a `cc_import` and a `java_import`.
