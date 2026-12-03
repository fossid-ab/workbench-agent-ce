"""Unit tests for the evaluate-gates vulnerability gate, including VEX."""

import argparse
from unittest.mock import MagicMock

import pytest

from workbench_agent.api.exceptions import ApiError
from workbench_agent.api.services.component_approval_service import ScanApprovals
from workbench_agent.cli import parse_cmdline_args
from workbench_agent.handlers.evaluate_gates import (
    VEX_SUPPRESSING_STATES,
    GateResult,
    GateResults,
    _check_approvals_gate,
    _check_vulnerabilities_gate,
    _print_gate_summary,
)

GLOBAL = ["--api-url", "https://test.com", "--api-user", "u", "--api-token", "t"]


def _params(threshold="high", ignore_vex=False):
    return argparse.Namespace(fail_on_vuln_severity=threshold, ignore_vex=ignore_vex)


def _client(rows=None, error=None):
    client = MagicMock()
    if error is not None:
        client.vulnerability.list_scan_vulnerabilities.side_effect = error
    else:
        client.vulnerability.list_scan_vulnerabilities.return_value = rows or []
    return client


def _row(severity, vex=None, **extra):
    row = {"cve": "CVE-2026-0001", "component_name": "lib", "version": "1.0"}
    row["severity"] = severity
    if vex is not None:
        row["vuln_exp_status"] = vex
    row.update(extra)
    return row


def _gate(rows, **params):
    return _check_vulnerabilities_gate(_client(rows), "SCAN", _params(**params))


@pytest.mark.unit
class TestVulnerabilityGateBaseline:
    def test_at_threshold_fails(self):
        result = _gate([_row("CRITICAL")], threshold="high")
        assert result.passed is False
        assert result.count == 1

    def test_failure_names_counts_at_or_above_threshold(self, capsys):
        rows = [_row("critical"), _row("high"), _row("high"), _row("low")]
        result = _gate(rows, threshold="high")
        expected = "❌ Gate Failed: 3 vulnerabilities at HIGH or above (CRITICAL 1, HIGH 2)"
        assert result.message == expected
        assert result.count == 4
        assert expected in capsys.readouterr().out

    @pytest.mark.parametrize("severity", [None, "", "  ", "N/A"])
    def test_missing_or_null_severity_counts_as_other(self, severity):
        result = _gate([_row(severity), _row("low")], threshold="low")
        assert result.passed is False
        assert result.count == 2
        assert result.message.endswith("(LOW 1)")

    def test_severity_is_normalized(self):
        assert _gate([_row(" High ")], threshold="high").passed is False

    def test_breakdown_shown_when_passing(self, capsys):
        _gate([_row("low")], threshold="high")
        out = capsys.readouterr().out
        assert "By CVSS Score" in out
        assert " - LOW: 1" in out

    def test_breakdown_lists_other(self, capsys):
        _gate([_row(None), _row("low")], threshold="high")
        out = capsys.readouterr().out
        assert "Found 2 vulnerabilities" in out
        assert " - OTHER: 1" in out

    def test_below_threshold_passes(self):
        result = _gate([_row("low"), _row("medium")], threshold="high")
        assert result.passed is True
        assert result.count == 2

    def test_other_severity_never_meets_threshold(self):
        assert _gate([_row("N/A")], threshold="low").passed is True

    def test_no_threshold_always_passes(self):
        assert _gate([_row("critical")], threshold=None).passed is True

    def test_no_vulnerabilities(self):
        result = _gate([])
        assert result.passed is True
        assert result.message == "No vulnerabilities found"

    def test_api_error_fails_only_with_threshold(self):
        client = _client(error=ApiError("boom"))
        assert _check_vulnerabilities_gate(client, "S", _params("high")).passed is False
        assert _check_vulnerabilities_gate(client, "S", _params(None)).passed is True


@pytest.mark.unit
class TestVulnerabilityGateVex:
    @pytest.mark.parametrize("state", sorted(VEX_SUPPRESSING_STATES))
    def test_suppressing_states_leave_the_gate(self, state):
        result = _gate([_row("critical", vex=state)])
        assert result.passed is True
        assert result.count == 0
        assert f"Suppressed by VEX: 1 ({state} 1)" in result.message

    @pytest.mark.parametrize("state", ["exploitable", "affected", "in_triage", "unknown", ""])
    def test_other_states_still_count(self, state):
        assert _gate([_row("critical", vex=state)]).passed is False

    def test_exploitable_will_not_fix_still_fails(self):
        row = _row("critical", vex="exploitable", vuln_exp_response="will_not_fix")
        assert _gate([row]).passed is False

    def test_rows_without_vex_count(self):
        assert _gate([_row("critical")]).passed is False

    def test_state_is_normalized(self):
        assert _gate([_row("critical", vex="  Not_Affected ")]).passed is True

    def test_only_unsuppressed_rows_decide(self, capsys):
        rows = [
            _row("critical", vex="not_affected"),
            _row("critical", vex="resolved"),
            _row("critical", vex="not_affected"),
            _row("low"),
        ]
        result = _gate(rows, threshold="high")
        assert result.passed is True
        assert result.count == 1
        assert "Suppressed by VEX: 3 (not_affected 2, resolved 1)" in result.message
        assert "Suppressed by VEX: 3 (not_affected 2, resolved 1)" in capsys.readouterr().out

    def test_remaining_critical_still_fails(self):
        rows = [_row("critical", vex="not_affected"), _row("critical")]
        result = _gate(rows, threshold="high")
        assert result.passed is False
        assert result.count == 1

    def test_suppressed_count_on_result(self):
        rows = [_row("critical", vex="not_affected"), _row("low")]
        result = _gate(rows, threshold="high")
        assert result.suppressed == 1
        assert _gate([_row("low")]).suppressed == 0

    def test_ignore_vex_counts_everything(self):
        rows = [_row("critical", vex="resolved")]
        result = _gate(rows, threshold="high", ignore_vex=True)
        assert result.passed is False
        assert result.count == 1

    def test_suppressed_rows_logged_at_debug(self, caplog):
        row = _row("high", vex="not_affected", vuln_exp_justification="code_not_reachable")
        with caplog.at_level("DEBUG", logger="workbench-agent"):
            _gate([row])
        expected = "CVE-2026-0001 in lib 1.0 (state=not_affected, justification=code_not_reachable)"
        assert expected in caplog.text


@pytest.mark.unit
class TestIgnoreVexFlag:
    def test_default_honours_vex(self):
        parsed = parse_cmdline_args(["evaluate-gates", *GLOBAL, "--project", "P", "--scan", "S"])
        assert parsed.ignore_vex is False

    def test_ignore_vex(self):
        parsed = parse_cmdline_args(
            ["evaluate-gates", *GLOBAL, "--project", "P", "--scan", "S", "--ignore-vex"]
        )
        assert parsed.ignore_vex is True


def _summary(vulns, threshold="high"):
    params = argparse.Namespace(
        fail_on_pending=False, fail_on_policy=False, fail_on_vuln_severity=threshold
    )
    other = GateResult(passed=True, count=0, message="")
    _print_gate_summary(params, GateResults(other, other, vulns, other))


@pytest.mark.unit
class TestGateSummary:
    def test_gate_line_shows_counted_and_suppressed(self, capsys):
        _summary(GateResult(passed=True, count=4, message="", suppressed=2))
        assert (
            "Vulnerability Gate: ✅ PASSED (Threshold: HIGH; 4 counted, 2 suppressed by VEX)"
            in (capsys.readouterr().out)
        )

    def test_gate_line_without_vex(self, capsys):
        _summary(GateResult(passed=False, count=3, message=""))
        assert (
            "Vulnerability Gate: ❌ FAILED (Threshold: HIGH; 3 counted)" in capsys.readouterr().out
        )

    def test_informational_line_shows_suppressed(self, capsys):
        _summary(GateResult(passed=True, count=1, message="", suppressed=2), threshold=None)
        assert "Vulnerabilities: 1, 2 suppressed by VEX ⚠️" in capsys.readouterr().out


# --- Component approvals gate ---


def _approval_row(component_id, status, **extra):
    row = {"id": component_id, "name": f"lib{component_id}", "version": "1.0"}
    row["approval_status"] = status
    row.update(extra)
    return row


def _approvals_client(rows=(), supported=True, request_error=None, read_error=None):
    client = MagicMock()
    client.approvals.is_supported.return_value = supported
    if request_error is not None:
        client.approvals.request_approvals.side_effect = request_error
    else:
        client.approvals.request_approvals.return_value = []
    if read_error is not None:
        client.approvals.get_scan_approvals.side_effect = read_error
    else:
        client.approvals.get_scan_approvals.return_value = ScanApprovals(components=list(rows))
    return client


def _approvals_gate(client, fail_on=None):
    params = argparse.Namespace(fail_on_approval_status=fail_on)
    return _check_approvals_gate(client, "PROJ", "SCAN", params)


@pytest.mark.unit
class TestApprovalsGate:
    ROWS = [
        _approval_row(1, "approved"),
        _approval_row(2, "rejected", approver_username="jdoe", approval_comment="GPL"),
        _approval_row(3, "pending"),
        _approval_row(4, "not_requested"),
    ]

    def test_requests_before_reading(self):
        client = _approvals_client(self.ROWS)
        _approvals_gate(client)
        client.approvals.request_approvals.assert_called_once_with("SCAN")
        client.approvals.get_scan_approvals.assert_called_once_with("PROJ", "SCAN")
        names = [c[0] for c in client.approvals.method_calls]
        assert names.index("request_approvals") < names.index("get_scan_approvals")

    def test_informational_shows_counts_and_passes(self, capsys):
        result = _approvals_gate(_approvals_client(self.ROWS))
        out = capsys.readouterr().out
        assert result.passed is True
        assert result.by_status == {"approved": 1, "pending": 1, "rejected": 1, "not_requested": 1}
        assert " - NOT REQUESTED: 1" in out
        assert "--fail-on-approval-status not specified" in out

    def test_fails_on_listed_status_and_names_components(self, capsys):
        result = _approvals_gate(_approvals_client(self.ROWS), fail_on=["rejected", "pending"])
        out = capsys.readouterr().out
        assert result.passed is False
        assert result.message == "❌ Gate Failed: 2 components (REJECTED 1, PENDING 1)"
        assert "lib2 1.0 [REJECTED] by jdoe: GPL" in out
        assert "lib4" not in out

    def test_passes_when_no_listed_status(self):
        rows = [_approval_row(1, "approved"), _approval_row(2, "pending")]
        assert _approvals_gate(_approvals_client(rows), fail_on=["rejected"]).passed is True

    def test_unsupported_version_skips_or_fails(self, capsys):
        client = _approvals_client(supported=False)
        assert _approvals_gate(client).passed is True
        assert "not supported for Workbench versions before 2026.3.0" in capsys.readouterr().out
        assert _approvals_gate(client, fail_on=["pending"]).passed is False
        client.approvals.request_approvals.assert_not_called()

    def test_request_error_still_reads(self):
        client = _approvals_client(self.ROWS, request_error=ApiError("boom"))
        result = _approvals_gate(client, fail_on=["not_requested"])
        assert result.passed is False
        client.approvals.get_scan_approvals.assert_called_once()

    def test_read_error_fails_only_with_flag(self):
        client = _approvals_client(read_error=ApiError("no permission"))
        assert _approvals_gate(client).passed is True
        assert _approvals_gate(client, fail_on=["pending"]).passed is False

    def test_summary_line(self, capsys):
        params = argparse.Namespace(
            fail_on_pending=False,
            fail_on_policy=False,
            fail_on_vuln_severity=None,
            fail_on_approval_status=["rejected"],
        )
        other = GateResult(passed=True, count=0, message="")
        approvals = GateResult(
            passed=False,
            count=2,
            message="",
            by_status={"approved": 1, "pending": 0, "rejected": 1, "not_requested": 0},
        )
        _print_gate_summary(params, GateResults(other, other, other, approvals))
        assert (
            "Component Approvals Gate: ❌ FAILED (Fail on: rejected; 1 approved, 1 rejected)"
            in capsys.readouterr().out
        )


@pytest.mark.unit
class TestApprovalStatusFlag:
    def _parse(self, value):
        return parse_cmdline_args(
            [
                "evaluate-gates",
                *GLOBAL,
                "--project",
                "P",
                "--scan",
                "S",
                "--fail-on-approval-status",
                value,
            ]
        )

    def test_parses_comma_separated(self):
        assert self._parse("pending, Rejected,not-requested").fail_on_approval_status == [
            "pending",
            "rejected",
            "not_requested",
        ]

    @pytest.mark.parametrize("value", ["approved", "pending,bogus", " , "])
    def test_rejects_invalid(self, value):
        with pytest.raises(SystemExit):
            self._parse(value)
