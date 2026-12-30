"""evaluate-gates --annotate: annotators run on the gate results and never change the result."""

import json
from unittest.mock import patch

import pytest
from test_evaluate_gates_results import GLOBAL, TARGETS, _client, _params  # noqa: F401

from workbench_agent.api.exceptions import ApiError
from workbench_agent.cli import parse_cmdline_args
from workbench_agent.cli.validators import validate_parsed_args
from workbench_agent.exceptions import ValidationError
from workbench_agent.handlers.evaluate_gates import handle_evaluate_gates
from workbench_agent.services.annotators import (
    GitHubAnnotator,
    GitLabAnnotator,
    annotator_names,
    get_annotator,
)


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


@pytest.fixture
def no_ci(monkeypatch):
    for name in ("GITHUB_ACTIONS", "GITHUB_STEP_SUMMARY", "GITLAB_CI"):
        monkeypatch.delenv(name, raising=False)


def _annotate_params(target, **overrides):
    overrides.setdefault("annotation_mode", None)
    return _params(annotate=target, annotation_file_path=None, **overrides)


def test_bare_flag_in_github_actions_annotates(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))

    passed = handle_evaluate_gates(_client(), _annotate_params("auto"))

    out = capsys.readouterr().out
    assert passed is False
    assert (
        "::error title=FossID%3A Pending files gate failed::1 file has matches to review. Review it"
        in out
    )
    assert "Annotations (github): 1 annotation, written to " in out
    assert "## FossID gate results" in summary.read_text()
    assert "src/a.c" not in summary.read_text()  # findings only in detailed mode


def _outcome():
    from workbench_agent.services.annotators import AnnotationOutcome

    return AnnotationOutcome(annotated=0)


def test_named_target_runs_outside_its_ci(tmp_path, monkeypatch, no_ci, capsys):
    monkeypatch.chdir(tmp_path)
    handle_evaluate_gates(_client(), _annotate_params("github"))
    assert "::error title=FossID%3A Pending files gate failed::" in capsys.readouterr().out


def test_no_ci_detected_warns_and_keeps_the_result(tmp_path, monkeypatch, no_ci, capsys):
    monkeypatch.chdir(tmp_path)
    client = _client()
    client.identification.get_pending_files.return_value = {}

    passed = handle_evaluate_gates(client, _annotate_params("auto"))

    out = capsys.readouterr().out
    assert passed is True
    assert "No annotations: no supported CI detected" in out
    assert "::" not in out
    assert list(tmp_path.iterdir()) == []


def test_annotator_error_warns_and_keeps_the_result(tmp_path, monkeypatch, no_ci, capsys):
    monkeypatch.chdir(tmp_path)
    with patch.object(GitHubAnnotator, "write", side_effect=RuntimeError("boom")):
        passed = handle_evaluate_gates(_client(), _annotate_params("github"))
    assert passed is False
    assert "Warning: github annotations failed: boom" in capsys.readouterr().out


def test_annotate_does_not_change_the_gate_output(tmp_path, monkeypatch, no_ci, capsys):
    monkeypatch.chdir(tmp_path)
    handle_evaluate_gates(_client(), _params())
    without = capsys.readouterr().out
    handle_evaluate_gates(_client(), _annotate_params("github"))
    assert capsys.readouterr().out.startswith(without.rstrip("\n"))


def _parse(*extra):
    return parse_cmdline_args(["evaluate-gates", *GLOBAL, "--project", "P", "--scan", "S", *extra])


def test_bare_annotate_means_auto():
    args = _parse("--annotate")
    assert args.annotate == "auto"
    assert args.annotation_file_path is None


def test_named_annotate_target():
    assert _parse("--annotate", "github").annotate == "github"


def test_no_annotate_by_default():
    assert _parse().annotate is None


def test_unknown_annotate_target_is_a_usage_error():
    with pytest.raises(SystemExit) as exit_info:
        _parse("--annotate", "jira")
    assert exit_info.value.code == 2


def test_annotation_file_path_needs_annotate():
    with pytest.raises(ValidationError, match="--annotation-file-path needs --annotate"):
        validate_parsed_args(_parse("--annotation-file-path", "out.json"))


def test_annotation_mode_needs_annotate():
    with pytest.raises(ValidationError, match="--annotation-mode needs --annotate"):
        validate_parsed_args(_parse("--annotation-mode", "detailed"))


def test_annotation_mode_choices():
    assert _parse("--annotate").annotation_mode is None
    assert _parse("--annotate", "--annotation-mode", "detailed").annotation_mode == "detailed"
    with pytest.raises(SystemExit):
        _parse("--annotate", "--annotation-mode", "everything")


# ------------------------------------------------------------------ modes


def test_summary_mode_makes_no_extra_workbench_calls(tmp_path, monkeypatch, no_ci):
    monkeypatch.chdir(tmp_path)
    client = _client()
    handle_evaluate_gates(client, _annotate_params("github"))
    client.identification.get_matches.assert_not_called()


def test_detailed_mode_looks_up_matches_and_writes_sarif(tmp_path, monkeypatch, no_ci, capsys):
    monkeypatch.chdir(tmp_path)
    client = _client()

    handle_evaluate_gates(client, _annotate_params("github", annotation_mode="detailed"))

    client.identification.get_matches.assert_called()
    sarif = json.loads((tmp_path / "fossid-gate-results.sarif").read_text())
    results = sarif["runs"][0]["results"]
    assert [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results] == [
        "src/a.c"
    ]
    assert "written to fossid-gate-results.sarif" in capsys.readouterr().out


def test_failed_lookups_warn_and_keep_the_finding(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    client = _client()
    client.identification.get_matches.side_effect = ApiError("boom")
    handle_evaluate_gates(client, _annotate_params("json", annotation_mode="detailed"))
    assert "could not be fetched for 1 pending file" in capsys.readouterr().out
    assert len(json.loads((tmp_path / "fossid-gate-results.json").read_text())["findings"]) == 1


def test_unreadable_pending_files_are_not_looked_up(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    client = _client()
    client.identification.get_pending_files.side_effect = ApiError("boom")
    handle_evaluate_gates(client, _annotate_params("json", annotation_mode="detailed"))
    client.identification.get_matches.assert_not_called()


@pytest.mark.parametrize("target", ["sarif", "github"])
def test_no_sarif_when_a_gate_that_can_fail_the_job_is_unreadable(
    tmp_path, monkeypatch, no_ci, capsys, target
):
    """Code scanning closes alerts that a SARIF file leaves out."""
    monkeypatch.chdir(tmp_path)
    client = _client()
    client.identification.get_pending_files.side_effect = ApiError("boom")

    passed = handle_evaluate_gates(client, _annotate_params(target, annotation_mode="detailed"))

    out = capsys.readouterr().out
    assert passed is False
    assert not (tmp_path / "fossid-gate-results.sarif").exists()
    assert "no SARIF written, because pending files could not be checked" in out
    assert ("::error title=FossID%3A Could not check pending files" in out) is (target == "github")


def test_sarif_is_written_when_only_an_advisory_gate_is_unreadable(tmp_path, monkeypatch, no_ci):
    """Without its option, the findings of that gate are never in the SARIF."""
    monkeypatch.chdir(tmp_path)
    client = _client()
    client.policy.get_policy_warnings.side_effect = ApiError("boom")

    handle_evaluate_gates(client, _annotate_params("sarif"))

    sarif = json.loads((tmp_path / "fossid-gate-results.sarif").read_text())
    assert len(sarif["runs"][0]["results"]) == 1


def test_unsupported_mode_falls_back_with_a_warning(tmp_path, monkeypatch, no_ci, capsys):
    monkeypatch.chdir(tmp_path)
    seen = []

    def write(self, results, path, env, mode):
        seen.append((mode, path))
        return _outcome()

    with (
        patch.object(GitHubAnnotator, "modes", ("summary",)),
        patch.object(GitHubAnnotator, "write", write),
    ):
        handle_evaluate_gates(_client(), _annotate_params("github", annotation_mode="detailed"))
    assert seen == [("summary", None)]
    assert "github has no detailed annotation mode; using summary." in capsys.readouterr().out


def test_policy_counter_split_reaches_the_gate_results(tmp_path, monkeypatch, no_ci):
    monkeypatch.chdir(tmp_path)
    client = _client()
    client.policy.get_policy_warnings.return_value = {
        "policy_warnings_total": 573,
        "identified_files_with_warnings": 51,
        "dependencies_with_warnings": 522,
    }
    handle_evaluate_gates(client, _annotate_params("json"))
    gate = json.loads((tmp_path / "fossid-gate-results.json").read_text())["gates"]
    assert gate["policy_warnings"]["summary"] == (
        "51 files and 522 dependencies have policy warnings."
    )


def test_build_failure_says_annotations_were_skipped(tmp_path, monkeypatch, no_ci, capsys):
    monkeypatch.chdir(tmp_path)
    with patch(
        "workbench_agent.handlers.evaluate_gates.build_summary",
        side_effect=RuntimeError("boom"),
    ):
        passed = handle_evaluate_gates(_client(), _annotate_params("github"))
    out = capsys.readouterr().out
    assert passed is False
    assert "Gate results not built, so no annotations: boom" in out
    assert "::" not in out


def _findings(tmp_path):
    return json.loads((tmp_path / "fossid-gate-results.json").read_text())["findings"]


def test_details_leave_out_gates_that_only_warn(tmp_path, monkeypatch, no_ci, capsys):
    """Pending files do not fail the job here, so their matches are not even looked up."""
    monkeypatch.chdir(tmp_path)
    client = _client()
    client.policy.get_policy_warnings.return_value = {"policy_warnings_total": 2}

    params = _annotate_params(
        "json", annotation_mode="detailed", fail_on_pending=False, fail_on_policy=True
    )
    handle_evaluate_gates(client, params)

    client.identification.get_matches.assert_not_called()
    assert {f["gate"] for f in _findings(tmp_path)} == {"policy_warnings"}
    assert "no details" not in capsys.readouterr().out


def _policy_client(dependencies=1):
    client = _client()
    client.identification.get_pending_files.return_value = {}
    client.policy.get_policy_warnings.return_value = {
        "policy_warnings_total": 1 + dependencies,
        "identified_files_with_warnings": 1,
        "dependencies_with_warnings": dependencies,
    }
    rules = {
        "policy_warnings_list": [
            {"id": 5, "type": "license_category", "license_category": "WEAK_COPYLEFT"}
        ]
    }
    client.policy.get_scan_identification_policy_warnings_info.return_value = rules
    client.policy.get_scan_dependency_policy_warnings_info.return_value = rules
    client.policy.get_files_under_policy_rule.return_value = [
        {"local_path": "src/a.c", "identification_id": 9}
    ]
    client.dependencies.list_dependencies.return_value = [
        {"component_id": 1, "name": "lib", "version": "1.0", "license_category": "WEAK_COPYLEFT"}
    ]
    return client


def test_policy_details_name_files_and_dependencies(tmp_path, monkeypatch, no_ci, capsys):
    monkeypatch.chdir(tmp_path)
    client = _policy_client()
    handle_evaluate_gates(
        client, _annotate_params("json", annotation_mode="detailed", fail_on_policy=True)
    )
    assert {f["summary"] for f in _findings(tmp_path)} == {
        "This file has a policy warning for weak copyleft licenses.",
        "1 dependency triggers policy rules: lib 1.0.",
    }
    client.policy.get_files_under_policy_rule.assert_called_once_with("SCAN", 5)
    assert "could not be listed" not in capsys.readouterr().out


def test_policy_list_that_does_not_add_up_warns_and_gives_the_count(
    tmp_path, monkeypatch, no_ci, capsys
):
    monkeypatch.chdir(tmp_path)
    handle_evaluate_gates(
        _policy_client(dependencies=27),
        _annotate_params("json", annotation_mode="detailed", fail_on_policy=True),
    )
    assert (
        "Warning: The dependencies with policy warnings could not be listed "
        "(found 1, but Workbench counts 27); only how many there are is reported."
    ) in capsys.readouterr().out
    summaries = {f["summary"] for f in _findings(tmp_path)}
    assert "27 dependencies have policy warnings." in summaries
    assert "This file has a policy warning for weak copyleft licenses." in summaries


@pytest.mark.parametrize(
    "mode, fails", [("summary", True), ("detailed", False)], ids=["summary", "only warns"]
)
def test_policy_lists_are_read_only_for_details(tmp_path, monkeypatch, no_ci, mode, fails):
    monkeypatch.chdir(tmp_path)
    client = _policy_client()
    params = _annotate_params("json", annotation_mode=mode, fail_on_policy=fails)
    handle_evaluate_gates(client, params)
    client.policy.get_scan_identification_policy_warnings_info.assert_not_called()
    client.dependencies.list_dependencies.assert_not_called()


@pytest.mark.parametrize("mode, noted", [("detailed", True), ("summary", False)])
def test_details_without_fail_on_options_say_so(tmp_path, monkeypatch, no_ci, capsys, mode, noted):
    monkeypatch.chdir(tmp_path)
    client = _client()

    handle_evaluate_gates(
        client, _annotate_params("github", annotation_mode=mode, fail_on_pending=False)
    )

    out = capsys.readouterr().out
    assert ("Annotations have no details: they list what fails the job" in out) is noted
    assert "::warning title=FossID%3A Pending files::1 file has matches" in out
    client.identification.get_matches.assert_not_called()


@pytest.mark.parametrize("target", ["github", "gitlab", "json"])
def test_an_error_in_the_details_keeps_the_summary(tmp_path, monkeypatch, no_ci, capsys, target):
    monkeypatch.chdir(tmp_path)
    with patch(
        "workbench_agent.services.gates.pending.build_findings",
        side_effect=KeyError("row"),
    ):
        passed = handle_evaluate_gates(
            _client(), _annotate_params(target, annotation_mode="detailed")
        )

    out = capsys.readouterr().out
    assert passed is False
    assert "Warning: Annotations have no details: " in out
    assert f"Annotations ({target}): 1 annotation" in out


@pytest.mark.parametrize("target", ["github", "sarif"])
def test_an_error_in_the_details_writes_no_sarif(tmp_path, monkeypatch, no_ci, capsys, target):
    """Code scanning would take a SARIF without results to mean that everything is fixed."""
    monkeypatch.chdir(tmp_path)
    with patch(
        "workbench_agent.services.gates.pending.look_up_top_matches", side_effect=KeyError("row")
    ):
        handle_evaluate_gates(_client(), _annotate_params(target, annotation_mode="detailed"))
    assert list(tmp_path.iterdir()) == []
    assert "etails" in capsys.readouterr().out


def test_annotator_without_summary_gets_its_lookups_and_no_warning(
    tmp_path, monkeypatch, no_ci, capsys
):
    """An annotator with only ``detailed`` runs in it by default, with its lookups, silently."""
    monkeypatch.chdir(tmp_path)
    client = _client()
    seen = []

    def write(self, results, path, env, mode):
        seen.append(mode)
        return _outcome()

    with (
        patch.object(GitHubAnnotator, "modes", ("detailed",)),
        patch.object(GitHubAnnotator, "write", write),
    ):
        handle_evaluate_gates(client, _annotate_params("github"))
    assert seen == ["detailed"]
    client.identification.get_matches.assert_called()
    assert "annotation mode" not in capsys.readouterr().out


# ------------------------------------------------------------------ GitLab


def test_bare_flag_in_gitlab_ci_writes_code_quality(tmp_path, monkeypatch, no_ci, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GITLAB_CI", "true")
    client = _client()

    passed = handle_evaluate_gates(client, _annotate_params("auto"))

    assert passed is False
    (entry,) = json.loads((tmp_path / "fossid-code-quality.json").read_text())
    assert entry["check_name"] == "fossid-pending_files"
    assert entry["severity"] == "blocker"
    assert entry["location"] == {"path": ".", "lines": {"begin": 1}}
    assert entry["description"].startswith("1 file has matches to review.")
    assert not (tmp_path / "fossid-gate-results.json").exists()
    client.identification.get_matches.assert_not_called()
    assert "Annotations (gitlab): 1 annotation, written to fossid-code-quality.json" in (
        capsys.readouterr().out
    )


def test_gitlab_target_with_annotation_file_path(tmp_path, monkeypatch, no_ci):
    monkeypatch.chdir(tmp_path)

    handle_evaluate_gates(
        _client(), _params(annotate="gitlab", annotation_file_path="cq.json", annotation_mode=None)
    )

    assert len(json.loads((tmp_path / "cq.json").read_text())) == 1
    assert not (tmp_path / "fossid-code-quality.json").exists()


def test_gitlab_detailed_mode_looks_up_matches_and_writes_findings(
    tmp_path, monkeypatch, no_ci, capsys
):
    monkeypatch.chdir(tmp_path)
    client = _client()

    handle_evaluate_gates(
        client,
        _annotate_params("gitlab", annotation_mode="detailed"),
    )

    client.identification.get_matches.assert_called()
    note, entry = json.loads((tmp_path / "fossid-code-quality.json").read_text())
    assert note["check_name"] == "fossid-pending_files"
    assert entry["check_name"] == "fossid-pending_identification"
    assert entry["location"]["path"] == "src/a.c"
    assert "Annotations (gitlab): 2 annotations, written to fossid-code-quality.json" in (
        capsys.readouterr().out
    )


def test_gitlab_annotator_error_keeps_the_result(tmp_path, monkeypatch, no_ci, capsys):
    monkeypatch.chdir(tmp_path)
    with patch.object(GitLabAnnotator, "write", side_effect=OSError("read-only")):
        passed = handle_evaluate_gates(_client(), _annotate_params("gitlab"))
    assert passed is False
    assert "Warning: gitlab annotations failed: read-only" in capsys.readouterr().out


# ------------------------------------------------------------ file targets

MATCH = {"7": {"artifact": "zlib", "version": "1.3", "match_type": "file"}}


@pytest.mark.parametrize("mode, looked_up", [(None, 0), ("summary", 0), ("detailed", 1)])
def test_json_target_writes_the_gate_results_in_the_mode(
    tmp_path, monkeypatch, no_ci, mode, looked_up
):
    monkeypatch.chdir(tmp_path)
    client = _client()
    client.identification.get_matches.return_value = MATCH

    passed = handle_evaluate_gates(client, _annotate_params("json", annotation_mode=mode))

    assert passed is False
    assert [p.name for p in tmp_path.iterdir()] == ["fossid-gate-results.json"]
    data = json.loads((tmp_path / "fossid-gate-results.json").read_text())
    assert data["gates"]["pending_files"]["top_matches_looked_up"] == looked_up
    assert ["top_match" in f["details"] for f in data["findings"]] == [True] * looked_up


def test_sarif_target_is_detailed_and_writes_only_sarif(tmp_path, monkeypatch, no_ci, capsys):
    monkeypatch.chdir(tmp_path)
    client = _client()
    client.policy.get_policy_warnings.return_value = {"policy_warnings_total": 2}

    handle_evaluate_gates(client, _annotate_params("sarif", fail_on_policy=True))

    client.identification.get_matches.assert_called()
    assert [p.name for p in tmp_path.iterdir()] == ["fossid-gate-results.sarif"]
    sarif = json.loads((tmp_path / "fossid-gate-results.sarif").read_text())
    assert len(sarif["runs"][0]["results"]) == 1
    out = capsys.readouterr().out
    assert "1 without a file left out" in out
    assert "annotation mode" not in out


def test_annotating_writes_no_json_next_to_it(tmp_path, monkeypatch, no_ci):
    monkeypatch.chdir(tmp_path)
    handle_evaluate_gates(_client(), _annotate_params("github", annotation_mode="detailed"))
    assert [p.name for p in tmp_path.iterdir()] == ["fossid-gate-results.sarif"]


# ------------------------------------------------------ every target and mode

#: What each target writes in each mode: the file, and whether it has the details.
OUTPUTS = {
    ("github", "summary"): (None, False),
    ("github", "detailed"): ("fossid-gate-results.sarif", True),
    ("gitlab", "summary"): ("fossid-code-quality.json", False),
    ("gitlab", "detailed"): ("fossid-code-quality.json", True),
    ("json", "summary"): ("fossid-gate-results.json", False),
    ("json", "detailed"): ("fossid-gate-results.json", True),
    ("sarif", "detailed"): ("fossid-gate-results.sarif", True),
}


def test_every_target_and_mode_is_covered():
    assert set(OUTPUTS) == {(n, m) for n in annotator_names() for m in get_annotator(n).modes}


@pytest.mark.parametrize("fails", [True, False], ids=["failing", "only warning"])
@pytest.mark.parametrize("target, mode", OUTPUTS)
def test_output_says_what_was_found_and_what_to_do(
    tmp_path, monkeypatch, no_ci, capsys, target, mode, fails
):
    """The summary always tells of the pending file; the details only when it fails the job."""
    monkeypatch.chdir(tmp_path)
    summary = tmp_path.parent / f"{tmp_path.name}-summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    client = _client()
    client.identification.get_matches.return_value = MATCH
    file_name, detailed = OUTPUTS[(target, mode)]

    passed = handle_evaluate_gates(
        client, _annotate_params(target, annotation_mode=mode, fail_on_pending=fails)
    )

    assert passed is not fails
    assert [p.name for p in tmp_path.iterdir()] == ([file_name] if file_name else [])
    written = (tmp_path / file_name).read_text() if file_name else ""
    commands = [line for line in capsys.readouterr().out.splitlines() if line.startswith("::")]
    shown = written + "\n".join(commands) + (summary.read_text() if summary.exists() else "")

    finding = "This file matches zlib 1.3."
    assert (finding in shown) is (detailed and fails)
    assert client.identification.get_matches.called is (detailed and fails)
    if target != "sarif":  # SARIF holds only what has a file
        assert "1 file has matches to review." in shown
    if target != "sarif" or fails:
        assert "Review it in Workbench" in shown
    assert bool(commands) is summary.exists() is (target == "github")
