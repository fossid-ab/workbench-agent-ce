# Design

## Context

See proposal.md. `handlers/evaluate_gates.py` reads pending files (`identification.get_pending_files`) and the policy warning total (`policy.get_policy_warnings`) for its gates and builds Workbench links (`links.workbench_links`). The Code Quality report needs that data, plus, optionally, each pending file's top KB match (`identification.get_matches`).

## Goals / Non-Goals

**Goals:**
- A GitLab component with one documented input, so its data source can change without touching the output.
- A report built from the gate results, cheap by default (`--gitlab-code-quality-fast`) and license-aware when asked (`--gitlab-code-quality`).

**Non-Goals:**
- Changes to gate behavior, the HTTP client, or Workbench wire schemas.

## Decisions

1. **Own package, optional.** `workbench_agent/gitlab/` holds everything GitLab-specific. `evaluate-gates` imports it inside `_write_gitlab_code_quality`, only when a report is requested, so the module loads without it. `cli/validators.py` checks for the package with `importlib.util.find_spec` when either flag is set and raises `ValidationError` (exit 2) naming the flag and saying the component is not included in this build, before any Workbench call.

2. **Built from the gate results.** `GateResult.items` carries the pending-files gate's paths; the policy gate's `count` is the total. Both gates now set `errored` on an API or network error. When either errored, the report is not written and a warning is printed, so a report never claims a clean scan it could not read. Gate results, messages and exit codes are otherwise unchanged.

3. **`ScanFindings` is the component's input contract.** `collector.scan_findings` builds it from the gate results; the Code Quality writer reads only it. A JSON output of the agent can later fill the same object in-process. Its JSON shape (`ScanFindings.to_dict()`):

   | Field | Type | Meaning |
   |---|---|---|
   | `project` | string | Project name (or code) |
   | `scan` | string | Scan name (or code) |
   | `pending_files[]` | list | Files awaiting identification |
   | `pending_files[].path` | string | Path relative to the scanned root, as in the repository |
   | `pending_files[].link` | `{url, message}` or null | Opens that file in Workbench |
   | `pending_files[].top_match` | object or null | Best KB match; null when not looked up, none, or lookup failed |
   | `top_match.component`, `.version`, `.author` | string | Matched component |
   | `top_match.match_type` | string | `file` or `partial` |
   | `top_match.hits` | string | How much matched, as Workbench reports it |
   | `top_match.matched_file` | string | Path of the matched file in the component |
   | `top_match.source_url` | string | Where the component comes from |
   | `top_match.file_license`, `.file_license_category` | string | License in the matched file, and its Workbench category |
   | `top_match.component_license`, `.component_license_category` | string | License of the component, and its category |
   | `pending_link` | `{url, message}` or null | The scan's pending list, for files without their own link |
   | `policy.warnings` | integer | The scan's policy warning total |
   | `policy.link` | `{url, message}` or null | Where policy warnings are reviewed |
   | `top_matches_looked_up` | boolean | Whether top matches were fetched |

   Categories are upper-case Workbench license categories (`STRONG_COPYLEFT`, `WEAK_COPYLEFT`, `PERMISSIVE`, ...). Empty strings mean unknown.

4. **At most one report per run.** An argparse mutually exclusive group; `gitlab` is in the flag names so they cannot be mistaken for another platform's output.

5. **Severity.** `--gitlab-code-quality`: a pending file is `critical` when its match's file or component license category is `STRONG_COPYLEFT` or `WEAK_COPYLEFT`, `minor` otherwise (including no match). `--gitlab-code-quality-fast`: pending files are `major`. The policy finding is `major` in both. Pass/fail stays with the gates and the exit code.

6. **Top-match lookups.** `collector.look_up_top_matches` calls `get_matches` per pending file, 8 at a time on a thread pool (below the HTTP session's pool of 10). The first match is the best. A failed lookup leaves that file without a match and prints one warning.

7. **Policy finding on `.`.** GitLab needs a path for every finding; policy warnings belong to components. `.` shows as `.:1` and links to the repository's file list.

8. **API boundary.** The only change under `api/` is `WorkbenchLinks.file(path)`, a URL builder: `/nui/scans/<id>/audit/all?path=<base64 path, URL-encoded>` on 2026.1+, the pending list before.
