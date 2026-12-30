# Design

## Finding the manifest

Workbench's dependency rows, in order:

1. `manifest_path` of the direct dependency: file and lines. Seen for Maven.
2. A project named after its manifest: `PyPI::docs/requirements.txt:N/A:`.
3. A project's name: `NPM::my-app:1.0.0:`. The manifest is the one in the checkout that declares it, the nearest to the root first.

`detailed_dependency_info` gives the packages from the direct dependency down, so a transitive dependency is placed at its direct one, which the summary names. With several chains, the shortest wins.

No match means no part. Without the checkout, only 1 and 2 work.

## Decisions

- **`parts`, not one finding per dependency.** One finding each would turn a single annotation into dozens and change every annotator.
- **The severity is the rule's, from Workbench's severity.** GitHub reads `security-severity` from rules only. The rules are already one per severity, so each has a fixed score in GitHub's range. The CVSS scores are in the result's message.
- **Reading the checkout is bounded**: hidden and installed-package folders are skipped, and there are limits on folders and file size. Files outside the checkout are never read.
- **Categories.** The branch scan uses main's, `fossid-workbench`, since both cover the whole repository. The changed-files scan has its own: two uploads with one category for the same commit replace each other.
