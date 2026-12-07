"""
ScanFindings is the input contract of the GitLab component.

A JSON output of the agent that feeds this component must provide these
fields; changing them is a change to that contract.
"""

from workbench_agent.gitlab.model import Link, PendingFile, PolicySummary, ScanFindings, TopMatch


def test_to_dict_is_the_documented_json_shape():
    findings = ScanFindings(
        project="P",
        scan="S",
        pending_files=[
            PendingFile(
                path="vendor/a.c",
                link=Link("https://wb/file", "Identify this file in Workbench"),
                top_match=TopMatch(component="op6", file_license="GPL-2.0-only"),
            )
        ],
        pending_link=Link("https://wb/pending", "Review Pending IDs in Workbench"),
        policy=PolicySummary(warnings=3, link=Link("https://wb/policy")),
        top_matches_looked_up=True,
    )

    data = findings.to_dict()

    assert set(data) == {
        "project",
        "scan",
        "pending_files",
        "pending_link",
        "policy",
        "top_matches_looked_up",
    }
    assert set(data["pending_files"][0]) == {"path", "link", "top_match"}
    assert set(data["pending_files"][0]["link"]) == {"url", "message"}
    assert set(data["pending_files"][0]["top_match"]) == {
        "component",
        "version",
        "author",
        "match_type",
        "hits",
        "matched_file",
        "source_url",
        "file_license",
        "file_license_category",
        "component_license",
        "component_license_category",
    }
    assert data["policy"] == {"warnings": 3, "link": {"url": "https://wb/policy", "message": ""}}


def test_optional_parts_are_null():
    data = ScanFindings(project="P", scan="S", pending_files=[PendingFile("a.c")]).to_dict()
    assert data["pending_files"] == [{"path": "a.c", "link": None, "top_match": None}]
    assert data["pending_link"] is None
    assert data["policy"] == {"warnings": 0, "link": None}
    assert data["top_matches_looked_up"] is False
