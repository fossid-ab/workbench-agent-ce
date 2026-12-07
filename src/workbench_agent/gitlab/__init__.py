"""
GitLab output for Workbench scan results.

A self-contained component behind ``evaluate-gates --gitlab-code-quality`` and
``--gitlab-code-quality-fast``. It is built in three parts so each can be
maintained, replaced or left out on its own:

- ``model``: ``ScanFindings``, the input the GitLab outputs are rendered
  from. Its fields are the contract a future JSON output of the agent must
  fill to feed this component.
- ``collector``: builds ``ScanFindings`` from the gate results, and looks up
  top KB matches.
- ``code_quality``: renders ``ScanFindings`` as a GitLab Code Quality report.

``evaluate-gates`` imports this package only when a GitLab report is asked
for. A smaller build can leave it out: the GitLab flags then fail CLI
validation with an error saying the component is not included.
"""
