# workbench_agent/services/annotators/sarif.py

"""
SARIF 2.1.0 from gate results, for code scanning tools that read it (GitHub
code scanning, Azure DevOps, Jenkins Warnings NG).

SARIF results need a file, so only findings with a location are written, and
those that group dependencies as one result per part, at its manifest. The rest
stay in the gate annotations and summaries. Each result carries its ``id`` as a
partial fingerprint, so tools can track it across runs.
"""

from dataclasses import replace
from typing import Any, Dict, List
from urllib.parse import quote

from workbench_agent.services.gate_results.model import (
    GATE_LABELS,
    STATUS_FAILED,
    Finding,
    GateResults,
)
from workbench_agent.services.gate_results.text import plain_text

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
#: Where the SARIF goes when ``--annotation-file-path`` is not given.
DEFAULT_PATH = "fossid-gate-results.sarif"
TOOL_NAME = "FossID Workbench Agent"
TOOL_URI = "https://github.com/fossid-ab/workbench-agent-ce"
#: The partial fingerprint key that carries ``Finding.id``.
FINGERPRINT_KEY = "fossidFindingId/v1"
#: GitHub rejects a file with more results than this in one run.
MAX_RESULTS = 25_000


#: ``security-severity`` by vulnerability rule: GitHub shows a rule's alerts as
#: critical above 9, high from 7, medium from 4 and low below, and reads it from the
#: rule only, so it follows Workbench's severity and not the CVSS score of one CVE.
#: The other rules are about licenses and review, which have no security severity.
SECURITY_SEVERITY = {
    "vulnerability/critical": "9.5",
    "vulnerability/high": "8.0",
    "vulnerability/medium": "5.5",
    "vulnerability/low": "2.0",
}


def level(finding: Finding) -> str:
    """``error`` when blocking, ``warning`` for critical or high risk, else ``note``."""
    if finding.blocking:
        return "error"
    return "warning" if finding.risk in ("critical", "high") else "note"


def _with_a_file(results: GateResults) -> List[Finding]:
    """Each finding with a location, and each located part as a finding of its own."""
    found: List[Finding] = []
    for finding in results.findings:
        if finding.location:
            found.append(finding)
        found += [
            replace(
                finding,
                id=part.id,
                component=part.component,
                summary=part.summary,
                action=part.action,
                message=part.message,
                location=part.location,
                parts=[],
            )
            for part in finding.parts
        ]
    return found


def located(results: GateResults) -> List[Finding]:
    """What goes into the SARIF: the first ``MAX_RESULTS`` with a file, riskiest first."""
    return _with_a_file(results)[:MAX_RESULTS]


def left_out_note(results: GateResults) -> str:
    """How many findings with a file did not fit; empty when all did."""
    over = len(_with_a_file(results)) - len(located(results))
    return f"{over:,} more left out, over the SARIF limit" if over else ""


def withheld_note(results: GateResults) -> str:
    """
    Why no SARIF may be written; empty when it may.

    Code scanning takes an alert that is not in the file as fixed. When a gate that
    can fail the job was not read, its findings are missing without being fixed.
    """
    unread = [
        GATE_LABELS.get(gate, gate).lower()
        for gate, entry in results.gates.items()
        if entry.enabled and entry.status == STATUS_FAILED
    ]
    if not unread:
        return ""
    return (
        f"no SARIF written, because {' and '.join(unread)} could not be checked: "
        "code scanning would take the missing findings as fixed"
    )


def _result(finding: Finding, rule_index: int) -> Dict[str, Any]:
    location = finding.location
    assert location is not None
    region: Dict[str, int] = {"startLine": location.begin_line}
    if location.end_line:
        region["endLine"] = location.end_line
    text = plain_text(finding.summary, finding.action, finding.links)
    return {
        "ruleId": finding.rule_id,
        "ruleIndex": rule_index,
        "level": level(finding),
        "message": {"text": text, "markdown": finding.message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": quote(location.path), "uriBaseId": "%SRCROOT%"},
                    "region": region,
                }
            }
        ],
        "partialFingerprints": {FINGERPRINT_KEY: finding.id},
        "properties": {
            "gate": finding.gate,
            "kind": finding.kind,
            "risk": finding.risk,
            "blocking": finding.blocking,
        },
    }


def to_sarif(results: GateResults) -> Dict[str, Any]:
    """A SARIF log with one run: the rules used and a result per located finding."""
    findings = located(results)
    rule_ids = sorted({f.rule_id for f in findings})
    rules = []
    for rule_id in rule_ids:
        rule = results.rules.get(rule_id)
        entry: Dict[str, Any] = {"id": rule_id}
        if rule:
            entry.update(
                name=rule.name,
                shortDescription={"text": rule.name},
                fullDescription={"text": rule.description},
                help={"text": rule.description},
            )
            if rule.help_url:
                entry["helpUri"] = rule.help_url
        tags = ["fossid", rule_id.split("/")[0]]
        entry["properties"] = {"tags": tags}
        if rule_id in SECURITY_SEVERITY:
            tags.append("security")  # GitHub reads the severity of security rules only
            entry["properties"]["security-severity"] = SECURITY_SEVERITY[rule_id]
        rules.append(entry)
    index = {rule_id: i for i, rule_id in enumerate(rule_ids)}
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": results.generator.get("version", ""),
                        "informationUri": TOOL_URI,
                        "rules": rules,
                    }
                },
                "results": [_result(f, index[f.rule_id]) for f in findings],
            }
        ],
    }


__all__ = [
    "DEFAULT_PATH",
    "FINGERPRINT_KEY",
    "left_out_note",
    "level",
    "located",
    "to_sarif",
    "withheld_note",
]
