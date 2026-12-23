"""Each gate's ``read``: what it asks Workbench, whether it passes, and what it keeps."""

import threading
from unittest.mock import MagicMock

import pytest

from workbench_agent.api.exceptions import ApiError, NetworkError
from workbench_agent.api.services.component_approval_service import ScanApprovals
from workbench_agent.services.gate_results.model import (
    GATES,
    STATUS_FAILED,
    STATUS_NOT_SUPPORTED,
    STATUS_OK,
)
from workbench_agent.services.gates import approvals, pending, policy, vulnerabilities
from workbench_agent.services.gates.base import GateOptions, GateRun
from workbench_agent.services.gates.results import read_gates
from workbench_agent.services.gates.vulnerabilities import VEX_SUPPRESSING_STATES


def _run(client, **options):
    return GateRun(client, "PROJ", "SCAN", GateOptions(**options))


# ------------------------------------------------------------------ pending files


def test_pending_lists_paths_in_order():
    client = MagicMock()
    client.identification.get_pending_files.return_value = {"2": "b.c", "1": "a.c", "3": ""}
    read = pending.read(_run(client, fail_on_pending=True))
    assert (read.status, read.passed, read.count, read.items) == (
        STATUS_OK,
        False,
        3,
        ["a.c", "b.c"],
    )


def test_pending_files_fail_only_with_the_option():
    client = MagicMock()
    client.identification.get_pending_files.return_value = {"1": "a.c"}
    assert pending.read(_run(client)).passed is True
    client.identification.get_pending_files.return_value = {}
    assert pending.read(_run(client, fail_on_pending=True)).passed is True


# ---------------------------------------------------------------- policy warnings


@pytest.mark.parametrize("total", [0, "0"])
def test_no_policy_warnings(total):
    client = MagicMock()
    client.policy.get_policy_warnings.return_value = {"policy_warnings_total": total}
    read = policy.read(_run(client, fail_on_policy=True))
    assert (read.status, read.passed, read.count, read.by_source) == (STATUS_OK, True, 0, {})


def test_policy_warnings_are_split_by_source():
    client = MagicMock()
    client.policy.get_policy_warnings.return_value = {
        "policy_warnings_total": 5,
        "identified_files_with_warnings": 1,
        "dependencies_with_warnings": "4",
    }
    read = policy.read(_run(client, fail_on_policy=True))
    assert (read.passed, read.count) == (False, 5)
    assert read.by_source == {"files": 1, "dependencies": 4}
    assert policy.read(_run(client)).passed is True


@pytest.mark.parametrize("response", [None, [], {}, {"data": {}}, {"policy_warnings_total": "x"}])
def test_a_response_without_a_policy_count_is_a_failed_read(response):
    """Taking it for zero would pass the gate."""
    client = MagicMock()
    client.policy.get_policy_warnings.return_value = response
    read = policy.read(_run(client, fail_on_policy=True))
    assert (read.status, read.passed) == (STATUS_FAILED, False)


# ---------------------------------------------------------------- vulnerabilities


def _row(severity, vex=None, **extra):
    row = {"cve": "CVE-2026-0001", "component_name": "lib", "version": "1.0", "severity": severity}
    if vex is not None:
        row["vuln_exp_status"] = vex
    return {**row, **extra}


def _vulnerabilities(rows, threshold="high", **options):
    client = MagicMock()
    client.vulnerability.list_scan_vulnerabilities.return_value = rows
    return vulnerabilities.read(_run(client, vuln_threshold=threshold, **options))


@pytest.mark.parametrize(
    "severities, threshold, passed",
    [
        (["CRITICAL"], "high", False),
        ([" High "], "high", False),
        (["low", "medium"], "high", True),
        ([None, "low"], "low", False),
        (["N/A"], "low", True),
        (["critical"], None, True),
        ([], "low", True),
    ],
)
def test_vulnerabilities_fail_at_or_above_the_threshold(severities, threshold, passed):
    read = _vulnerabilities([_row(s) for s in severities], threshold)
    assert (read.passed, read.count, read.enabled) == (passed, len(severities), bool(threshold))


@pytest.mark.parametrize("state", sorted(VEX_SUPPRESSING_STATES) + ["  Not_Affected "])
def test_vex_takes_a_cve_out_of_the_gate(state):
    row = _row("critical", vex=state)
    read = _vulnerabilities([row, _row("low")])
    assert (read.passed, read.count, read.suppressed) == (True, 1, [row])


@pytest.mark.parametrize("state", ["exploitable", "affected", "in_triage", "unknown", ""])
def test_other_vex_states_still_count(state):
    assert _vulnerabilities([_row("critical", vex=state)]).passed is False


def test_vex_suppressed_cves_are_counted_by_state(capsys):
    rows = [_row("critical", vex=s) for s in ("not_affected", "resolved", " Not_Affected")]
    _vulnerabilities(rows)
    assert "Suppressed by VEX: 3 (not_affected 2, resolved 1)" in capsys.readouterr().out


def test_ignore_vex_counts_everything():
    read = _vulnerabilities([_row("critical", vex="resolved")], ignore_vex=True)
    assert (read.passed, read.count, read.suppressed) == (False, 1, [])


def test_suppressed_cves_are_logged_at_debug(caplog):
    row = _row("high", vex="not_affected", vuln_exp_justification="code_not_reachable")
    with caplog.at_level("DEBUG", logger="workbench-agent"):
        _vulnerabilities([row])
    assert "CVE-2026-0001 in lib 1.0 (state=not_affected, justification=code_not_reachable)" in (
        caplog.text
    )


# ------------------------------------------------------------ component approvals


def _approval(component_id, status, **extra):
    return {
        "id": component_id,
        "name": f"lib{component_id}",
        "version": "1.0",
        "approval_status": status,
        **extra,
    }


ROWS = [
    _approval(1, "approved"),
    _approval(2, "rejected", approver_username="jdoe", approval_comment="GPL"),
    _approval(3, "pending"),
    _approval(4, "not_requested"),
]


def _approvals_client(rows=ROWS, supported=True, request_error=None, read_error=None, missing=()):
    client = MagicMock()
    client.approvals.is_supported.return_value = supported
    client.approvals.request_approvals.return_value = []
    client.approvals.request_approvals.side_effect = request_error
    client.approvals.get_scan_approvals.side_effect = read_error
    client.approvals.get_scan_approvals.return_value = ScanApprovals(
        components=list(rows), missing_ids=set(missing)
    )
    return client


def test_approvals_are_only_read_by_default(capsys):
    client = _approvals_client()
    read = approvals.read(_run(client))
    client.approvals.request_approvals.assert_not_called()
    client.approvals.get_scan_approvals.assert_called_once_with("PROJ", "SCAN")
    assert (read.passed, read.count, read.items) == (True, 4, ROWS)
    assert "re-run with --request-approvals" in capsys.readouterr().out


def test_approvals_are_requested_before_they_are_read(capsys):
    client = _approvals_client()
    approvals.read(_run(client, request_approvals=True))
    names = [c[0] for c in client.approvals.method_calls]
    assert names.index("request_approvals") < names.index("get_scan_approvals")
    assert "--request-approvals" not in capsys.readouterr().out


@pytest.mark.parametrize(
    "fail_on, passed",
    [(["rejected"], False), (["pending", "approved"], False), (["bogus"], True), ([], True)],
)
def test_approvals_fail_on_the_statuses_given(fail_on, passed):
    assert approvals.read(_run(_approvals_client(), approval_fail_on=fail_on)).passed is passed


def test_an_unnormalized_status_counts():
    rows = [_approval(1, None), _approval(2, " Rejected ")]
    for status in ("not_requested", "rejected"):
        read = approvals.read(_run(_approvals_client(rows), approval_fail_on=[status]))
        assert read.passed is False


def test_an_older_workbench_cannot_check_approvals():
    client = _approvals_client(supported=False)
    read = approvals.read(_run(client, request_approvals=True))
    assert (read.status, read.passed) == (STATUS_NOT_SUPPORTED, True)
    assert approvals.read(_run(client, approval_fail_on=["pending"])).passed is False
    client.approvals.request_approvals.assert_not_called()


def test_a_failed_request_still_reads_and_says_so(capsys, caplog):
    client = _approvals_client(request_error=ApiError("boom"))
    with caplog.at_level("WARNING", logger="workbench-agent"):
        read = approvals.read(_run(client, request_approvals=True, approval_fail_on=["pending"]))
    assert read.passed is False
    out = capsys.readouterr().out
    assert out.count("Failed to request component approvals") == 1
    assert "approval could not be requested" in out and "--request-approvals" not in out
    assert not caplog.records


def test_components_missing_from_the_project_are_warned(capsys):
    approvals.read(_run(_approvals_client(missing={7, 8})))
    assert "2 components of this scan not found" in capsys.readouterr().out


# ---------------------------------------------------------------- every gate


def _unreadable(error):
    client = _approvals_client(read_error=error)
    client.identification.get_pending_files.side_effect = error
    client.policy.get_policy_warnings.side_effect = error
    client.vulnerability.list_scan_vulnerabilities.side_effect = error
    return client


ALL_FAIL = dict(
    fail_on_pending=True, fail_on_policy=True, vuln_threshold="high", approval_fail_on=["pending"]
)


@pytest.mark.parametrize("fails", [True, False])
@pytest.mark.parametrize(
    "error, reason",
    [
        (ApiError("detail"), "Workbench returned an error"),
        (NetworkError("detail"), "the connection to Workbench failed"),
    ],
)
def test_a_failed_read_fails_only_a_gate_that_can_fail(error, reason, fails, capsys):
    reads = read_gates(_run(_unreadable(error), **(ALL_FAIL if fails else {})))
    for read in reads.values():
        assert (read.status, read.passed, read.error) == (STATUS_FAILED, not fails, reason)
    assert capsys.readouterr().out.count("⚠️ Warning: Failed to check") == 4


def test_gates_are_read_at_once_and_returned_in_gate_order():
    """Each read waits until all four have started: run one by one, this would time out."""
    started = threading.Barrier(len(GATES), timeout=5)

    def once_all_started(value):
        def respond(*args, **kwargs):
            started.wait()
            return value

        return respond

    client = _approvals_client()
    client.identification.get_pending_files.side_effect = once_all_started({})
    client.policy.get_policy_warnings.side_effect = once_all_started({"policy_warnings_total": 0})
    client.vulnerability.list_scan_vulnerabilities.side_effect = once_all_started([])
    client.approvals.get_scan_approvals.side_effect = once_all_started(ScanApprovals())

    reads = read_gates(_run(client))

    assert list(reads) == list(GATES)
    assert all(read.status == STATUS_OK for read in reads.values())


def test_a_bug_in_a_read_is_not_swallowed():
    client = _approvals_client()
    client.policy.get_policy_warnings.side_effect = KeyError("bug")
    with pytest.raises(KeyError):
        read_gates(_run(client))
