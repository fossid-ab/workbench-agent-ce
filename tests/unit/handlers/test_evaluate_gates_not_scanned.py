"""evaluate-gates says what was never scanned, and does not fail the job for it."""

import json

import pytest
from test_evaluate_gates_results import TARGETS, _client, _params

from workbench_agent.api.utils.process_waiter import StatusResult
from workbench_agent.handlers.evaluate_gates import handle_evaluate_gates
from workbench_agent.services.annotators.github import step_summary
from workbench_agent.services.gate_results.model import GATES, Target
from workbench_agent.services.gates import GateRead, build_summary

NO_KB = "No KB scan has run"
NO_DA = "No dependency analysis has run"


@pytest.fixture(autouse=True)
def _resolved(monkeypatch):
    monkeypatch.setattr(
        "workbench_agent.handlers.evaluate_gates.resolve_project_and_scan",
        lambda *_, **__: TARGETS,
    )


def _scan(kb, da, pending=None):
    client = _client()
    client.identification.get_pending_files.return_value = pending or {}
    status = client.status_check
    status.check_scan_status.return_value = StatusResult(status=kb, raw_data={})
    status.check_dependency_analysis_status.return_value = StatusResult(status=da, raw_data={})
    return client


def _run(client, capsys, **params):
    passed = handle_evaluate_gates(client, _params(**params))
    return passed, capsys.readouterr().out


def test_dependencies_only_passes_and_says_files_were_not_checked(capsys):
    passed, out = _run(_scan("NEW", "FINISHED"), capsys, fail_on_pending=False)
    assert passed is True
    assert f"Pending files: ➖ not checked\n   {NO_KB}, so no files were checked." in out
    assert f"Policy warnings: ✅ nothing found\n   {NO_KB}: only dependencies" in out


def test_a_fail_option_without_a_kb_scan_warns_but_passes(capsys):
    passed, out = _run(_scan("NEW", "FINISHED"), capsys, fail_on_pending=True)
    assert passed is True
    assert "Pending files: ⚠️ not checked" in out
    assert "Run a KB scan to use this gate." in out


def test_files_only_says_dependencies_were_not_checked(capsys):
    passed, out = _run(_scan("FINISHED", "NEW"), capsys, fail_on_pending=True)
    assert passed is True
    assert "Pending files: ✅ nothing found\nPolicy" in out
    assert f"Vulnerabilities: ✅ nothing found\n   {NO_DA}: only files" in out


def test_nothing_scanned_is_never_nothing_found(capsys):
    passed, out = _run(_scan("NEW", "NEW"), capsys, fail_on_pending=True)
    assert passed is True
    assert "nothing found" not in out
    assert "Neither a KB scan nor a dependency analysis has run" in out


def test_both_scanned_says_nothing_more(capsys):
    _, out = _run(_scan("FINISHED", "FINISHED"), capsys)
    assert "Pending files: ✅ nothing found" in out
    assert "not checked" not in out and NO_KB not in out and NO_DA not in out


def test_pending_files_without_a_kb_scan_still_fail(capsys):
    passed, out = _run(_scan("NEW", "FINISHED", {"1": "a.c"}), capsys, fail_on_pending=True)
    assert passed is False
    assert "Pending files: ❌ fails the job" in out
    assert "no files were checked" not in out


@pytest.mark.parametrize("fail_on_pending", [True, False])
def test_only_a_gate_with_its_option_is_annotated(monkeypatch, tmp_path, capsys, fail_on_pending):
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    path = tmp_path / "gl.json"
    params = {"annotate": "gitlab", "annotation_file_path": str(path)}
    _run(_scan("NEW", "FINISHED"), capsys, fail_on_pending=fail_on_pending, **params)
    entries = [e for e in json.loads(path.read_text()) if NO_KB in e["description"]]
    assert len(entries) == (1 if fail_on_pending else 0)
    assert all(e["severity"] != "blocker" for e in entries)


def test_json_says_what_was_not_checked(tmp_path, capsys):
    path = tmp_path / "results.json"
    _run(_scan("NEW", "FINISHED"), capsys, annotate="json", annotation_file_path=str(path))
    gates = json.loads(path.read_text())["gates"]
    assert {gate["status"] for gate in gates.values()} <= {"ok", "not_supported"}
    pending, vulnerabilities = gates["pending_files"], gates["vulnerabilities"]
    assert (pending["checked"], pending["coverage"]) == (False, "")
    assert vulnerabilities["checked"] is True
    assert vulnerabilities["coverage"].startswith(NO_KB)


def test_step_summary_does_not_call_an_unchecked_gate_passed():
    read = GateRead(status="ok", enabled=False, passed=True, count=0)
    results = build_summary(
        reads={gate: read for gate in GATES},
        project=Target("P", "P"),
        scan=Target("S", "S"),
        overall_passed=True,
        not_scanned=["files"],
    )
    text = step_summary(results)
    assert f"| Pending files | ➖ Not checked | {NO_KB}, so no files were checked. |" in text
    assert f"| Policy warnings | ✅ Passed | 0<br>{NO_KB}: only dependencies" in text
