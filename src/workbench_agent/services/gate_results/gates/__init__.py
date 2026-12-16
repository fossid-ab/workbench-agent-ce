"""
One module per ``evaluate-gates`` gate: what it found, in words and as findings.

Each has the same two functions, so one gate can change without the others, and
its summary without its findings:

- ``summarize``: what it found in words and numbers, from the gate's read alone.
- ``build_findings``: its findings, from the same read and any lookups.

``common`` is what they share. No module here imports another gate's or calls
Workbench (``tests/unit/services/gate_results/test_boundaries.py`` checks this).
"""
