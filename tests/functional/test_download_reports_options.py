"""
Functional tests for download-reports: report generation and report options.

``download-reports`` is run against the read-only SDK-TEST-DND fixture project
(the one the live API tests use) for each report type and each report option:
scan reports from its IDENTIFIED-WITH-DA scan, which has identified
components, dependency analysis and vulnerabilities, and project reports from
the whole project. Nothing is created or changed on the server apart from the
generated reports. The tests check that Workbench generated the report and the
agent saved it (exit code, no per-report errors, a non-empty file with the
expected extension). They do not inspect the report contents.

The project and scan names follow the API tests' overrides:
``WORKBENCH_TEST_PROJECT_NAME`` and ``WORKBENCH_TEST_IDENTIFIED_WITH_DA_SCAN_NAME``
(or ``WORKBENCH_TEST_DA_SCAN_NAME``). The tests skip when either is missing.

Options that need a newer Workbench are skipped on older servers; where the
agent is expected to refuse an option on an older server, that is tested
instead.

Set ``REPORTS_OUTPUT_DIR`` to keep the downloaded reports (CI uploads them as
an artifact); each run gets its own subfolder there. Otherwise they go to
pytest's temporary directory.
"""

import os
import re
import subprocess
import uuid
from datetime import datetime
from pathlib import Path
from typing import Iterable, Optional

import pytest

pytestmark = [pytest.mark.functional, pytest.mark.reports, pytest.mark.requires_workbench]

# Same defaults and overrides as tests/api/conftest.py.
DEFAULT_TEST_PROJECT_NAME = "SDK-TEST-DND"
DEFAULT_REPORT_SCAN_NAME = "IDENTIFIED-WITH-DA"

V2025_1 = (2025, 1, 0)
V2026_3 = (2026, 3, 0)

# Report types per scope with the extension the agent saves them under, and
# the Workbench version that introduced or removed them.
SCAN_REPORTS = {
    "html": "html",
    "dynamic_top_matched_components": "html",
    "string_match": "xlsx",
    "component-notices": "txt",
    "aggregated-notices": "xlsx",
    "xlsx": "xlsx",
    "spdx": "rdf",
    "spdx_lite": "xlsx",
    "cyclone_dx": "json",
}
PROJECT_REPORTS = {
    "xlsx": "xlsx",
    "spdx": "rdf",
    "spdx_lite": "xlsx",
    "cyclone_dx": "json",
}
INTRODUCED_IN = {"aggregated-notices": V2025_1}


def _version_tuple(version: str) -> tuple:
    match = re.match(r"(\d+)\.(\d+)\.(\d+)", version or "")
    return tuple(int(p) for p in match.groups()) if match else (0, 0, 0)


@pytest.fixture(scope="module")
def server_version(workbench_config) -> tuple:
    """Workbench version as a (year, minor, patch) tuple."""
    from workbench_agent.api import WorkbenchClient
    from workbench_agent.api.exceptions import NetworkError

    try:
        client = WorkbenchClient(
            api_url=workbench_config["url"],
            api_user=workbench_config["user"],
            api_token=workbench_config["token"],
        )
        version = client.get_workbench_version()
    except NetworkError as exc:
        pytest.skip(f"Workbench unavailable for functional tests: {exc}")
    print(f"\n[REPORTS] Workbench version: {version}")
    return _version_tuple(version)


@pytest.fixture(scope="module")
def reports_root(tmp_path_factory) -> Path:
    custom = os.environ.get("REPORTS_OUTPUT_DIR")
    if custom:
        # A fresh subfolder per run, so reports from an earlier run can never
        # satisfy this run's assertions.
        run_id = f"{datetime.now():%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:6]}"
        root = Path(custom) / run_id
        root.mkdir(parents=True)
        return root
    return tmp_path_factory.mktemp("reports")


@pytest.fixture(scope="module")
def project_name() -> str:
    """The read-only fixture project (overrides the functional default)."""
    return os.environ.get("WORKBENCH_TEST_PROJECT_NAME", DEFAULT_TEST_PROJECT_NAME)


@pytest.fixture(scope="module")
def report_scan(workbench_config, project_name) -> str:
    """Name of the existing scan to report on; skips if it is not on the server."""
    from workbench_agent.api import WorkbenchClient
    from workbench_agent.api.exceptions import (
        NetworkError,
        ProjectNotFoundError,
        ScanNotFoundError,
    )
    from workbench_agent.services.resolver_service import ResolverService

    scan_name = (
        os.environ.get("WORKBENCH_TEST_IDENTIFIED_WITH_DA_SCAN_NAME")
        or os.environ.get("WORKBENCH_TEST_DA_SCAN_NAME")
        or DEFAULT_REPORT_SCAN_NAME
    )
    try:
        client = WorkbenchClient(
            api_url=workbench_config["url"],
            api_user=workbench_config["user"],
            api_token=workbench_config["token"],
        )
        resolver = ResolverService(client.projects, client.scans)
        project_code = resolver.find_project(project_name)
        resolver.find_scan(name=scan_name, project_code=project_code)
    except (ProjectNotFoundError, ScanNotFoundError) as exc:
        pytest.skip(f"Report fixture {project_name!r} / {scan_name!r} not found: {exc}")
    except NetworkError as exc:
        pytest.skip(f"Workbench unavailable for functional tests: {exc}")
    print(f"\n[REPORTS] Using project '{project_name}', scan '{scan_name}'")
    return scan_name


def _run_download(
    project_name: str,
    scan_name: Optional[str],
    scope: str,
    report_types: Optional[Iterable[str]],
    save_dir: Path,
    *flags: str,
) -> subprocess.CompletedProcess:
    save_dir.mkdir(parents=True, exist_ok=True)
    cmd = ["workbench-agent", "download-reports", "--project-name", project_name]
    if scan_name:
        cmd += ["--scan-name", scan_name]
    cmd += ["--report-scope", scope, "--report-save-path", str(save_dir)]
    if report_types:
        cmd += ["--report-type", ",".join(report_types)]
    cmd += list(flags)
    print(f"[REPORTS] {' '.join(cmd[1:])}")
    return subprocess.run(cmd, capture_output=True, text=True)


def _assert_succeeded(result: subprocess.CompletedProcess) -> None:
    output = result.stdout + result.stderr
    assert result.returncode == 0, (
        f"download-reports failed with exit code {result.returncode}\n"
        f"STDOUT: {result.stdout}\nSTDERR: {result.stderr}"
    )
    # The command exits 0 when at least one report succeeds, so check that
    # none of the requested reports failed.
    assert "Error processing" not in output, f"A report failed:\n{output}"


def _assert_report_saved(save_dir: Path, report_type: str, extension: str) -> Path:
    safe_type = re.sub(r"[^\w\-]+", "_", report_type)
    matches = sorted(save_dir.glob(f"*-{safe_type}.{extension}"))
    found = sorted(p.name for p in save_dir.iterdir())
    assert matches, f"No {report_type} report (*.{extension}) saved in {save_dir}; found {found}"
    assert matches[0].stat().st_size > 0, f"{matches[0].name} is empty"
    return matches[0]


def _requires(server_version: tuple, minimum: tuple) -> None:
    if server_version < minimum:
        pytest.skip(f"Needs Workbench {'.'.join(map(str, minimum))}+")


class TestReportGeneration:
    """Every report type generates and downloads with default options."""

    @pytest.mark.parametrize("report_type", sorted(SCAN_REPORTS))
    def test_scan_report(
        self, server_version, report_scan, project_name, reports_root, report_type
    ):
        _requires(server_version, INTRODUCED_IN.get(report_type, (0, 0, 0)))
        save_dir = reports_root / "scan-defaults" / report_type
        result = _run_download(project_name, report_scan, "scan", [report_type], save_dir)
        _assert_succeeded(result)
        _assert_report_saved(save_dir, report_type, SCAN_REPORTS[report_type])

    @pytest.mark.parametrize("report_type", sorted(PROJECT_REPORTS))
    def test_project_report(self, report_scan, project_name, reports_root, report_type):
        # report_scan skips the test when the fixture project is missing.
        save_dir = reports_root / "project-defaults" / report_type
        result = _run_download(project_name, None, "project", [report_type], save_dir)
        _assert_succeeded(result)
        _assert_report_saved(save_dir, report_type, PROJECT_REPORTS[report_type])


class TestFileNotices:
    """file-notices is skipped from 2026.3.0 and downloaded before it."""

    def test_file_notices(self, server_version, report_scan, project_name, reports_root):
        save_dir = reports_root / "file-notices"
        result = _run_download(project_name, report_scan, "scan", ["file-notices"], save_dir)
        _assert_succeeded(result)
        saved = list(save_dir.glob("*-file-notices.*"))
        if server_version >= V2026_3:
            assert not saved, f"file-notices should not be downloaded: {saved}"
            assert "nothing to download" in result.stdout
        else:
            _assert_report_saved(save_dir, "file-notices", "txt")

    def test_file_notices_with_other_types(
        self, server_version, report_scan, project_name, reports_root
    ):
        save_dir = reports_root / "file-notices-mixed"
        result = _run_download(
            project_name, report_scan, "scan", ["file-notices", "html"], save_dir
        )
        _assert_succeeded(result)
        _assert_report_saved(save_dir, "html", "html")
        if server_version >= V2026_3:
            assert not list(save_dir.glob("*-file-notices.*"))


@pytest.mark.parametrize("scope", ["scan", "project"])
class TestReportOptions:
    """Each report option is accepted by Workbench for both scopes."""

    def _download(self, scope, project_name, report_scan, save_dir, report_types, *flags):
        scan_name = report_scan if scope == "scan" else None
        return _run_download(project_name, scan_name, scope, report_types, save_dir, *flags)

    def test_spdx_omit_file_info(
        self, scope, server_version, report_scan, project_name, reports_root
    ):
        _requires(server_version, V2026_3)
        save_dir = reports_root / scope / "spdx-omit-file-info"
        result = self._download(
            scope, project_name, report_scan, save_dir, ["spdx"], "--spdx-omit-file-info"
        )
        _assert_succeeded(result)
        _assert_report_saved(save_dir, "spdx", "rdf")

    @pytest.mark.parametrize("version", ["1.5", "1.6", "1.7"])
    def test_cyclonedx_version(
        self, scope, version, server_version, report_scan, project_name, reports_root
    ):
        if version != "1.5":
            _requires(server_version, V2026_3)
        save_dir = reports_root / scope / f"cyclonedx-{version}"
        result = self._download(
            scope,
            project_name,
            report_scan,
            save_dir,
            ["cyclone_dx"],
            "--cyclonedx-version",
            version,
        )
        _assert_succeeded(result)
        _assert_report_saved(save_dir, "cyclone_dx", "json")

    def test_xlsx_include_dependency_details(
        self, scope, server_version, report_scan, project_name, reports_root
    ):
        _requires(server_version, V2025_1)
        save_dir = reports_root / scope / "xlsx-dependency-details"
        result = self._download(
            scope,
            project_name,
            report_scan,
            save_dir,
            ["xlsx"],
            "--xlsx-include-dependency-details",
        )
        _assert_succeeded(result)
        _assert_report_saved(save_dir, "xlsx", "xlsx")

    def test_xlsx_abbreviated(self, scope, report_scan, project_name, reports_root):
        # Scan reports send the content type as ``type``, project reports as
        # ``report_content_type``; running both scopes covers both.
        save_dir = reports_root / scope / "xlsx-abbreviated"
        result = self._download(
            scope, project_name, report_scan, save_dir, ["xlsx"], "--xlsx-abbreviated"
        )
        _assert_succeeded(result)
        _assert_report_saved(save_dir, "xlsx", "xlsx")

    def test_all_options_together(
        self, scope, server_version, report_scan, project_name, reports_root
    ):
        """Every option at once: each report only gets the options for its type."""
        _requires(server_version, V2026_3)
        report_types = ["cyclone_dx", "spdx", "xlsx"] + (["html"] if scope == "scan" else [])
        save_dir = reports_root / scope / "all-options"
        result = self._download(
            scope,
            project_name,
            report_scan,
            save_dir,
            report_types,
            "--spdx-omit-file-info",
            "--cyclonedx-version",
            "1.7",
            "--xlsx-include-dependency-details",
            "--xlsx-abbreviated",
            "--html-abbreviated",
        )
        _assert_succeeded(result)
        _assert_report_saved(save_dir, "cyclone_dx", "json")
        _assert_report_saved(save_dir, "spdx", "rdf")
        _assert_report_saved(save_dir, "xlsx", "xlsx")
        if scope == "scan":
            _assert_report_saved(save_dir, "html", "html")


class TestHtmlOptions:
    """html is a scan-only report."""

    def test_html_abbreviated(self, report_scan, project_name, reports_root):
        save_dir = reports_root / "scan" / "html-abbreviated"
        result = _run_download(
            project_name, report_scan, "scan", ["html"], save_dir, "--html-abbreviated"
        )
        _assert_succeeded(result)
        _assert_report_saved(save_dir, "html", "html")


class TestOptionsRefusedOnOlderServers:
    """Before 2026.3.0 the agent refuses options the server would ignore."""

    @pytest.mark.parametrize(
        "report_type,flags",
        [
            ("spdx", ["--spdx-omit-file-info"]),
            ("cyclone_dx", ["--cyclonedx-version", "1.7"]),
        ],
    )
    def test_refused_before_26_3(
        self, server_version, report_scan, project_name, reports_root, report_type, flags
    ):
        if server_version >= V2026_3:
            pytest.skip("Server supports these options")
        save_dir = reports_root / "refused" / report_type
        result = _run_download(project_name, report_scan, "scan", [report_type], save_dir, *flags)
        assert result.returncode != 0, (
            f"Expected download-reports to refuse {flags} on Workbench "
            f"{'.'.join(map(str, server_version))}\nSTDOUT: {result.stdout}"
        )
        assert not any(save_dir.iterdir()), "No report should have been saved"
