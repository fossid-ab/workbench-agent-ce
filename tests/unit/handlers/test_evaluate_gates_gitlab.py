"""evaluate-gates writes a GitLab Code Quality report of its gate results when asked."""

import argparse
import json
from unittest.mock import MagicMock, patch

import pytest

from workbench_agent.api.exceptions import ApiError, ProcessTimeoutError
from workbench_agent.handlers.evaluate_gates import handle_evaluate_gates
from workbench_agent.services.types import ResolvedTargets

TARGETS = ResolvedTargets(
    project_code="PROJ",
    scan_code="SCAN",
    project_created=False,
    scan_is_new=False,
    scan_info={"id": 1, "code": "SCAN", "name": "Scan", "project_id": 3},
)


def _params(gitlab_code_quality=None, gitlab_code_quality_fast=None, **overrides):
    values = dict(
        command="evaluate-gates",
        project_name="Proj",
        scan_name="Scan",
        scan_number_of_tries=5,
        scan_wait_time=1,
        fail_on_pending=True,
        fail_on_policy=False,
        fail_on_vuln_severity=None,
        ignore_vex=False,
        fail_on_approval_status=None,
        request_approvals=False,
        gitlab_code_quality=gitlab_code_quality,
        gitlab_code_quality_fast=gitlab_code_quality_fast,
    )
    values.update(overrides)
    return argparse.Namespace(**values)


def _client():
    client = MagicMock()
    client.identification.get_pending_files.return_value = {"11": "src/a.c"}
    client.identification.get_matches.return_value = {
        "7": {
            "artifact": "op6",
            "file_license": "GPL-2.0-only",
            "file_license_category": "STRONG_COPYLEFT",
        }
    }
    client.policy.get_policy_warnings.return_value = {"policy_warnings_total": 1}
    client.vulnerability.list_scan_vulnerabilities.return_value = []
    client.links.workbench_links.return_value = None
    return client


@pytest.fixture(autouse=True)
def _resolved():
    with (
        patch(
            "workbench_agent.handlers.evaluate_gates.resolve_project_and_scan",
            return_value=TARGETS,
        ),
        patch("workbench_agent.handlers.evaluate_gates.evaluate_gates_pre_flight_check"),
    ):
        yield


def _report(path):
    return {f["location"]["path"]: f for f in json.loads(path.read_text())}


def test_graded_report_is_written_even_when_a_gate_fails(tmp_path):
    path = tmp_path / "r.json"
    client = _client()

    passed = handle_evaluate_gates(client, _params(gitlab_code_quality=str(path)))

    assert passed is False  # the pending gate is enforced and a file is pending
    report = _report(path)
    assert report["src/a.c"]["severity"] == "critical"
    assert "matching op6 under GPL-2.0-only" in report["src/a.c"]["description"]
    assert report["."]["severity"] == "major"
    client.identification.get_matches.assert_called_once_with("SCAN", "src/a.c")


def test_fast_report_reuses_the_gate_results(tmp_path):
    path = tmp_path / "r.json"
    client = _client()

    handle_evaluate_gates(client, _params(gitlab_code_quality_fast=str(path)))

    assert {p: f["severity"] for p, f in _report(path).items()} == {
        "src/a.c": "major",
        ".": "major",
    }
    client.identification.get_matches.assert_not_called()
    # The gates' own reads, no second set for the report.
    client.identification.get_pending_files.assert_called_once()
    client.policy.get_policy_warnings.assert_called_once()


def test_report_follows_the_gates_when_they_only_report(tmp_path):
    path = tmp_path / "r.json"
    passed = handle_evaluate_gates(
        _client(), _params(gitlab_code_quality_fast=str(path), fail_on_pending=False)
    )
    assert passed is True
    assert set(_report(path)) == {"src/a.c", "."}


def test_clean_scan_writes_an_empty_report(tmp_path):
    path = tmp_path / "r.json"
    client = _client()
    client.identification.get_pending_files.return_value = {}
    client.policy.get_policy_warnings.return_value = {"policy_warnings_total": 0}

    assert handle_evaluate_gates(client, _params(gitlab_code_quality=str(path))) is True
    assert json.loads(path.read_text()) == []


def test_no_report_without_a_flag(tmp_path):
    client = _client()
    with patch("workbench_agent.gitlab.code_quality.GitLabCodeQuality.write") as write:
        handle_evaluate_gates(client, _params())
    write.assert_not_called()
    client.identification.get_matches.assert_not_called()


@pytest.mark.parametrize("failing", ["pending", "policy"])
def test_no_report_from_a_failed_read(tmp_path, capsys, failing):
    path = tmp_path / "r.json"
    client = _client()
    if failing == "pending":
        client.identification.get_pending_files.side_effect = ApiError("boom")
    else:
        client.policy.get_policy_warnings.side_effect = ApiError("boom")

    handle_evaluate_gates(
        client, _params(gitlab_code_quality_fast=str(path), fail_on_pending=False)
    )

    assert not path.exists()
    assert "GitLab Code Quality report not written" in capsys.readouterr().out


def test_no_report_when_preflight_fails(tmp_path):
    path = tmp_path / "r.json"
    with patch(
        "workbench_agent.handlers.evaluate_gates.evaluate_gates_pre_flight_check",
        side_effect=ProcessTimeoutError("still scanning"),
    ):
        assert handle_evaluate_gates(_client(), _params(gitlab_code_quality=str(path))) is False
    assert not path.exists()
