"""
One module per ``evaluate-gates`` gate: what it found, in words and as findings.

Each has the same three functions, so one gate can change without the others:

- ``build_findings``: its findings, from a gate that was read.
- ``gate_summary``: one plain sentence on what it found.
- ``gate_links``: the Workbench pages where its findings are handled.

``common`` is what they share. No module here imports another gate's or calls
Workbench (``tests/unit/services/gate_results/test_boundaries.py`` checks this).
"""
