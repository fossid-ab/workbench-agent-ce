"""evaluate-gates: its options, and what a run prints."""

from unittest.mock import patch

import pytest
from test_evaluate_gates_results import GLOBAL, TARGETS, _client, _params  # noqa: F401

from workbench_agent.api.exceptions import ApiError
from workbench_agent.api.services.component_approval_service import ScanApprovals
from workbench_agent.api.services.links_service import WorkbenchLinks
from workbench_agent.cli import parse_cmdline_args
from workbench_agent.handlers.evaluate_gates import handle_evaluate_gates


@pytest.fixture(autouse=True)
def _resolved():
    with (
        patch(
            "workbench_agent.handlers.evaluate_gates.resolve_project_and_scan", return_value=TARGETS
        ),
        patch("workbench_agent.handlers.evaluate_gates.evaluate_gates_pre_flight_check"),
    ):
        yield


def _console(capsys, client=None, **options):
    passed = handle_evaluate_gates(client or _client(), _params(**options))
    return passed, capsys.readouterr().out


def test_every_gate_has_a_block_and_the_result_comes_last(capsys):
    client = _client()
    client.links.workbench_links.return_value = WorkbenchLinks(
        "https://wb/api.php", 42, workbench_version="2026.3.1", project_id=7
    )
    passed, out = _console(capsys, client)
    assert passed is False
    assert "Pending files: ❌ fails the job" in out
    assert "   1 file has matches to review.\n" in out
    assert "Review it in Workbench." not in out
    assert "What fails the job (1):\n - src/a.c: This file has matches." in out
    assert out.index("What fails the job") < out.index("Next Steps:")
    assert out.index("Next Steps:") < out.index("Overall Gate Status: ❌ FAILED")
    steps = out[out.index("Next Steps:") : out.index("Overall Gate Status")]
    assert steps.count("🔗") == 1 and "/audit/pending" in steps


def test_findings_in_the_console_cost_no_workbench_call(capsys):
    client = _client()
    _console(capsys, client)
    client.identification.get_matches.assert_not_called()
    client.policy.get_scan_identification_policy_warnings_info.assert_not_called()


@pytest.mark.parametrize("fails", [True, False])
def test_an_unreadable_gate_never_looks_clean(capsys, fails):
    client = _client()
    client.identification.get_pending_files.side_effect = ApiError("down")
    passed, out = _console(capsys, client, fail_on_pending=fails)
    assert passed is not fails
    block = out[out.index("Pending files:") : out.index("Policy warnings:")]
    assert "could not be checked" in block and "✅" not in block
    assert "Re-run the job." in block


def test_a_rejected_component_is_named_without_annotations(capsys):
    client = _client()
    client.approvals.is_supported.return_value = True
    client.approvals.get_scan_approvals.return_value = ScanApprovals(
        components=[{"id": 1, "name": "libb", "version": "2.0", "approval_status": "rejected"}]
    )
    passed, out = _console(
        capsys, client, fail_on_pending=False, fail_on_approval_status=["rejected"]
    )
    assert passed is False
    assert "Component approvals: ❌ fails the job" in out
    assert " - libb 2.0 is rejected for use in this project." in out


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
