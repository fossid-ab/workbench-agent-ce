## Why

Workbench can accept a request and still fail the operation. `import-da`, `import-sbom` and `analyze` reported such an import as completed, and `scan-git` scanned without the new code after a failed clone. Write commands also carried on when an earlier operation was still running at the wait limit, and `scan` removed the content of an existing scan before it knew that its archive could be created.

## What Changes

- An import that Workbench reports as failed or cancelled fails the command, with the reason.
- A Git clone that Workbench reports as failed or cancelled fails the command before anything is scanned.
- A write command stops when an earlier operation is still running at the wait limit. A status that cannot be read is still skipped.
- `scan` removes existing content only when its upload is ready.

## Impact

- Specs: `preflight-and-status-waiting`, `import-da-command`, `import-sbom-command`, `analyze-command`, `scan-git-command`, `scan-command`.
- Pipelines that passed after a failed import or clone now fail.

## Non-goals

- Changing the wait limits.
- Rejecting an empty folder in `scan`.
