"""The collector builds ScanFindings from gate results and looks up top matches."""

import threading
from unittest.mock import MagicMock

from workbench_agent.api.exceptions import ApiError
from workbench_agent.gitlab import collector
from workbench_agent.gitlab.collector import look_up_top_matches, scan_findings
from workbench_agent.gitlab.model import Link, TopMatch

MATCHES = {
    "7": {
        "artifact": "op6",
        "version": "1.0",
        "file_license": "GPL-2.0-only",
        "file_license_category": "strong_copyleft",
        "artifact_license": "GPL-2.0-or-later",
        "artifact_license_category": "STRONG_COPYLEFT",
        "match_type": "partial",
        "file": "drivers/vsf.c",
        "url": "https://github.com/x/op6",
    },
    "8": {"artifact": "second-best"},
}


def _links():
    links = MagicMock()
    links.pending = {"url": "https://wb/pending", "message": "Review Pending IDs in Workbench"}
    links.policy = {"url": "https://wb/policy", "message": "Review policy warnings in Workbench"}
    links.file.side_effect = lambda path: {"url": f"https://wb/file/{path}", "message": "m"}
    return links


def test_scan_findings_from_gate_results():
    findings = scan_findings(
        project="P",
        scan="S",
        pending_paths=["src/b.c", "src/a.c", "", "src/a.c"],
        policy_warnings=2,
        workbench_links=_links(),
    )

    assert [f.path for f in findings.pending_files] == ["src/a.c", "src/b.c"]
    assert all(f.top_match is None for f in findings.pending_files)
    assert findings.pending_files[0].link == Link("https://wb/file/src/a.c", "m")
    assert findings.pending_link == Link("https://wb/pending", "Review Pending IDs in Workbench")
    assert findings.policy.warnings == 2
    assert findings.policy.link.url == "https://wb/policy"
    assert findings.top_matches_looked_up is False


def test_scan_findings_with_top_matches():
    match = TopMatch(component="op6")
    findings = scan_findings(
        project="P",
        scan="S",
        pending_paths=["a.c", "b.c"],
        policy_warnings=0,
        top_matches={"a.c": match},
    )
    assert findings.top_matches_looked_up is True
    assert [f.top_match for f in findings.pending_files] == [match, None]


def test_without_links_nothing_is_linked():
    findings = scan_findings(project="P", scan="S", pending_paths=["a.c"], policy_warnings=1)
    assert findings.pending_link is None
    assert findings.policy.link is None
    assert findings.pending_files[0].link is None


def test_top_match_is_the_first_match_with_its_licenses():
    client = MagicMock()
    client.identification.get_matches.return_value = MATCHES

    matches = look_up_top_matches(client, "SCAN", ["src/a.c"])

    assert matches == {
        "src/a.c": TopMatch(
            component="op6",
            version="1.0",
            match_type="partial",
            matched_file="drivers/vsf.c",
            source_url="https://github.com/x/op6",
            file_license="GPL-2.0-only",
            file_license_category="STRONG_COPYLEFT",
            component_license="GPL-2.0-or-later",
            component_license_category="STRONG_COPYLEFT",
        )
    }


def test_no_lookups_without_paths():
    client = MagicMock()
    assert look_up_top_matches(client, "SCAN", []) == {}
    client.identification.get_matches.assert_not_called()


def test_a_failed_lookup_leaves_that_file_without_a_match(capsys):
    client = MagicMock()
    client.identification.get_matches.side_effect = ApiError("boom")
    assert look_up_top_matches(client, "SCAN", ["a.c", "b.c"]) == {}
    assert "KB matches could not be fetched for 2 pending file(s)" in capsys.readouterr().out


def test_lookups_run_in_parallel():
    paths = [f"src/f{i}.c" for i in range(20)]
    in_flight, peak, lock = [0], [0], threading.Lock()
    # Two lookups wait for each other: run one at a time, they would time out.
    barrier = threading.Barrier(2, timeout=5)

    def get_matches(scan_code, path):
        with lock:
            in_flight[0] += 1
            peak[0] = max(peak[0], in_flight[0])
        if path in ("src/f0.c", "src/f1.c"):
            barrier.wait()
        try:
            return {"1": {"artifact": path}}
        finally:
            with lock:
                in_flight[0] -= 1

    client = MagicMock()
    client.identification.get_matches.side_effect = get_matches
    matches = look_up_top_matches(client, "SCAN", paths)

    assert client.identification.get_matches.call_count == 20
    assert 1 < peak[0] <= collector.TOP_MATCH_WORKERS
    assert all(matches[p].component == p for p in paths)
