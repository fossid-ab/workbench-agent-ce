"""evaluate-gates writes its gate results as JSON with --annotate json."""

import argparse
import json
from unittest.mock import MagicMock, patch

import pytest

from workbench_agent.api.exceptions import ApiError, NetworkError, ProcessTimeoutError
from workbench_agent.cli import parse_cmdline_args
from workbench_agent.handlers.evaluate_gates import (
    _check_pending_files_gate,
    _check_policy_warnings_gate,
    _check_vulnerabilities_gate,
    handle_evaluate_gates,
)
from workbench_agent.services.types import ResolvedTargets

GLOBAL = ["--api-url", "https://test.com", "--api-user", "u", "--api-token", "t"]

TARGETS = ResolvedTargets(
    project_code="PROJ",
    scan_code="SCAN",
    project_created=False,
    scan_is_new=False,
    scan_info={"id": 1, "code": "SCAN", "name": "Scan", "project_id": 3},
)


def _params(save_path=None, **overrides):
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
        annotate="json" if save_path else None,
        annotation_mode=None,
        annotation_file_path=save_path,
    )
    values.update(overrides)
    return argparse.Namespace(**values)


def _client():
    client = MagicMock()
    client.api_url = "https://wb.example.com/api.php"
    client.get_workbench_version.return_value = "2026.3.0"
    client.identification.get_pending_files.return_value = {"11": "src/a.c"}
    client.identification.get_matches.return_value = {}
    client.policy.get_policy_warnings.return_value = {"policy_warnings_total": 0}
    client.vulnerability.list_scan_vulnerabilities.return_value = []
    client.approvals.is_supported.return_value = False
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


def test_results_written_when_a_gate_fails(tmp_path, capsys):
    path = tmp_path / "results.json"

    passed = handle_evaluate_gates(_client(), _params(str(path), annotation_mode="detailed"))

    assert passed is False
    data = json.loads(path.read_text())
    assert data["overall_passed"] is False
    assert data["project"]["code"] == "PROJ"
    assert {k: data["scan"][k] for k in ("name", "code", "id")} == {
        "name": "Scan",
        "code": "SCAN",
        "id": 1,
    }
    assert data["workbench"] == {"url": "https://wb.example.com", "version": "2026.3.0"}
    assert data["gates"]["pending_files"]["enabled"] is True
    assert data["gates"]["component_approvals"]["status"] == "not_supported"
    (finding,) = data["findings"]
    assert finding["location"]["path"] == "src/a.c"
    assert finding["blocking"] is True
    assert "Annotations (json): 2 annotations, written to" in capsys.readouterr().out


def test_pre_flight_failure_writes_nothing(tmp_path):
    path = tmp_path / "results.json"
    with patch(
        "workbench_agent.handlers.evaluate_gates.evaluate_gates_pre_flight_check",
        side_effect=ProcessTimeoutError("slow"),
    ):
        assert handle_evaluate_gates(_client(), _params(str(path))) is False
    assert not path.exists()


def test_no_option_means_no_extra_calls(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    client = _client()
    client.policy.get_policy_warnings.return_value = {"policy_warnings_total": 2}

    handle_evaluate_gates(client, _params())

    client.identification.get_matches.assert_not_called()
    assert list(tmp_path.iterdir()) == []


def test_option_does_not_change_the_gate_output(tmp_path, capsys):
    handle_evaluate_gates(_client(), _params())
    without = capsys.readouterr().out
    handle_evaluate_gates(_client(), _params(str(tmp_path / "r.json")))
    with_results = capsys.readouterr().out

    assert with_results.startswith(without.rstrip("\n"))


def test_unwritable_path_warns_and_keeps_the_result(tmp_path, capsys):
    blocker = tmp_path / "file"
    blocker.write_text("")
    client = _client()
    client.identification.get_pending_files.return_value = {}

    passed = handle_evaluate_gates(client, _params(str(blocker / "results.json")))

    assert passed is True
    assert "Warning: json annotations failed" in capsys.readouterr().out


def test_builder_error_warns_and_keeps_the_result(tmp_path, capsys):
    with patch(
        "workbench_agent.handlers.evaluate_gates.build_summary",
        side_effect=RuntimeError("bug"),
    ):
        passed = handle_evaluate_gates(_client(), _params(str(tmp_path / "r.json")))
    assert passed is False  # the pending gate's result, unchanged
    assert "Warning: No annotations: gate results not built: bug" in capsys.readouterr().out


def test_failed_read_reported_as_check_error(tmp_path):
    path = tmp_path / "results.json"
    client = _client()
    client.policy.get_policy_warnings.side_effect = ApiError("down")

    handle_evaluate_gates(
        client, _params(str(path), fail_on_policy=True, annotation_mode="detailed")
    )

    data = json.loads(path.read_text())
    assert data["gates"]["policy_warnings"]["status"] == "failed"
    errors = [f for f in data["findings"] if f["kind"] == "check_error"]
    assert errors[0]["details"]["gate"] == "policy_warnings"
    assert errors[0]["blocking"] is True


@pytest.mark.parametrize("fails", [True, False], ids=["gate fails", "advisory"])
@pytest.mark.parametrize(
    "error, reason",
    [
        (ApiError("secret detail"), "Workbench returned an error"),
        (NetworkError("secret detail"), "the connection to Workbench failed"),
    ],
)
def test_failed_reads_give_a_short_reason(tmp_path, error, reason, fails):
    path = tmp_path / "results.json"
    client = _client()
    client.identification.get_pending_files.side_effect = error
    client.policy.get_policy_warnings.side_effect = error
    client.vulnerability.list_scan_vulnerabilities.side_effect = error
    client.approvals.is_supported.return_value = True
    client.approvals.get_scan_approvals.side_effect = error

    options = dict(
        fail_on_pending=fails,
        fail_on_policy=fails,
        fail_on_vuln_severity="high" if fails else None,
        fail_on_approval_status=["rejected"] if fails else None,
    )
    handle_evaluate_gates(client, _params(str(path), **options))

    text = path.read_text()
    assert "secret detail" not in text
    assert [gate["summary"] for gate in json.loads(text)["gates"].values()] == [
        f"{label} could not be checked: {reason}."
        for label in ("Pending files", "Policy warnings", "Vulnerabilities", "Component approvals")
    ]


# ------------------------------------------------- gate rows and read errors


def test_pending_gate_keeps_paths_and_marks_errors():
    client = _client()
    client.identification.get_pending_files.return_value = {"2": "b.c", "1": "a.c"}
    assert _check_pending_files_gate(client, "SCAN", _params()).items == ["a.c", "b.c"]

    client.identification.get_pending_files.side_effect = ApiError("down")
    assert _check_pending_files_gate(client, "SCAN", _params()).errored is True
    assert _check_pending_files_gate(client, "SCAN", _params(fail_on_pending=False)).errored


def test_policy_gate_marks_errors():
    client = _client()
    client.policy.get_policy_warnings.side_effect = ApiError("down")
    assert _check_policy_warnings_gate(client, "SCAN", _params()).errored is True


def test_vulnerability_gate_keeps_counted_and_suppressed_rows():
    client = _client()
    counted = {"cve": "CVE-1", "severity": "high"}
    suppressed = {"cve": "CVE-2", "severity": "critical", "vuln_exp_status": "not_affected"}
    client.vulnerability.list_scan_vulnerabilities.return_value = [counted, suppressed]

    result = _check_vulnerabilities_gate(client, "SCAN", _params())

    assert result.items == [counted]
    assert result.suppressed_items == [suppressed]

    client.vulnerability.list_scan_vulnerabilities.side_effect = ApiError("down")
    assert _check_vulnerabilities_gate(client, "SCAN", _params()).errored is True


def test_parser_accepts_the_option():
    args = parse_cmdline_args(
        ["evaluate-gates", *GLOBAL, "--project", "P", "--scan", "S"]
        + ["--annotate", "json", "--annotation-file-path", "out.json"]
    )
    assert args.annotation_file_path == "out.json"
