# component_approval quirks

## `approval_request_generation`

- Group is **`component_approval`**, not `scans`. Sent to `scans`, Workbench
  answers status `0` with the generic "An error occurred. Please check WebApp logs."
- Synchronous. `data` is the list of component ids whose request was just
  created; an empty list when every component already had one.
- Only identified components on files marked identified (`identifying_done`)
  and dependencies with `include_in_report = 1` get a request.
- License policy `approve` / `reject` sets the new request straight to
  `approved` / `rejected`; otherwise it is `pending`.
- Sends in-app (and possibly email) notifications to project approvers when it
  creates requests.
- Needs access to the scan. The scan must belong to a project.
