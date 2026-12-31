# Sample files for testing annotations

Not part of the agent and not meant to be merged. Copied from open source
packages so that a FossID scan finds something to review:

| File | From | License |
|---|---|---|
| `oss/nested_min_max.py` | pylint | GPL-2.0-or-later |
| `oss/context.py` | astroid | LGPL-2.1-or-later |
| `oss/sortedset.py` | sortedcontainers | Apache-2.0 |
| `oss/copied_snippet.py` | Own code around functions from PLY's `lex.py` | BSD |
| `oss/option.js` | commander | MIT |
| `oss/mccabe.py` | mccabe | MIT |

One existing source file also has a copied snippet, to check that only those
lines are reported.

To check policy warnings, which need a license that the scan identifies by itself:

| File | What | License |
|---|---|---|
| `licensed/shift_planner.py` | Own sample code with an SPDX tag | GPL-3.0-or-later |
| `licensed/tide_table.c` | Own sample code with the classic header | GPL-2.0-or-later |
| `licensed/paletteMixer.js` | Own sample code with an SPDX tag | LGPL-2.1-only |
| `requirements.txt` | Packages that are never installed | GPL and LGPL |

To check vulnerabilities, both in a listed package and in one that it brings in:

| File | What |
|---|---|
| `vulnerable/requirements.txt` | Old Jinja2 and requests versions that are never installed |
