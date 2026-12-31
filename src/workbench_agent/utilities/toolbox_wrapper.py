"""
Wrapper for FossID Toolbox invocations.

Used for blind-scan hashing (``fossid-toolbox hash``) and for the
``analyze`` command's dependency pipeline (``fossid-toolbox da``).
"""

from __future__ import annotations

import argparse
import contextlib
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import tomllib
import traceback
from dataclasses import dataclass
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from packaging import version as packaging_version

from workbench_agent.api.exceptions import ProcessError, ProcessTimeoutError
from workbench_agent.exceptions import FileSystemError, ValidationError
from workbench_agent.utilities.upload_data_prep import cleanup_temp_path

logger = logging.getLogger("workbench-agent")

# Minimum FossID Toolbox version supported by this Workbench Agent CE release.
MINIMUM_TOOLBOX_VERSION = "1.7.11"

DA_REPORT_NAME = "analyzer-result.json"
DA_SOURCES_NAME = "first-party-sources.json"

#: FDA scan-settings overlay looked for at the root of the analyzed path.
DA_SETTINGS_NAME = "fossid-settings.toml"

# Keys FDA refuses from a settings file found inside the scanned code: they
# redirect KB traffic or carry private-repository credentials. A detected
# file that sets one is not forwarded, since passing it with ``-s`` would
# make Toolbox trust it as if the user had named it.
_UNTRUSTED_SETTINGS_KEYS = ("da_host",)
_UNTRUSTED_SETTINGS_PREFIXES = (
    "da_artifactory_",
    "da_nexus_",
    "da_private_repo_",
    # Can make Toolbox run a build that the user did not ask for.
    "da_resolver",
)


def _toml_keys(node: Any) -> Iterator[str]:
    """Every key in a parsed TOML document, at any depth (tables, inline tables, arrays)."""
    if isinstance(node, dict):
        for key, value in node.items():
            yield key
            yield from _toml_keys(value)
    elif isinstance(node, list):
        for item in node:
            yield from _toml_keys(item)


@dataclass
class DaPipelineResult:
    """Outcome of a ``fossid-toolbox da --pipeline`` run."""

    report_path: str
    output_dir: str
    #: Sidecar listing the project's own source files, written only when
    #: ``emit_source_files`` was requested.
    sources_path: Optional[str] = None


# Namespace / kwargs attrs → Toolbox da --pipeline flags (string values).
_DA_PIPELINE_STRING_FLAGS = (
    ("ecosystem", "--ecosystem"),
    ("bazel_target", "--bazel-target"),
    ("bazel_path", "--bazel-path"),
    ("bazel_mode", "--bazel-mode"),
    ("gradle_project", "--gradle-project"),
    ("maven_path", "--maven-path"),
    ("gradle_path", "--gradle-path"),
)


#: First Toolbox version with ``da --resolver manager``.
RESOLVER_TOOLBOX_VERSION = "1.8.14"

# Build tool options of ``da --resolver manager``.
_DA_RESOLVER_FLAGS = (
    ("maven_path", "--maven-path"),
    ("gradle_path", "--gradle-path"),
    ("gradle_project", "--gradle-project"),
    ("make_path", "--make-path"),
    ("make_target", "--make-target"),
    ("make_log", "--make-log"),
)


def build_da_resolver_args(
    *,
    input_path: str,
    output_dir: str,
    build_tool: str,
    only_build_tool: bool,
    other_build_tools: Sequence[str] = (),
    install: bool = False,
    options: Optional[Dict[str, Any]] = None,
) -> List[str]:
    """
    Build the argument list for ``fossid-toolbox da --resolver manager``.

    ``build_tool`` and ``other_build_tools`` resolve their own builds. The Knowledge
    Base resolves the other manifests, unless ``only_build_tool`` is set.
    """
    args = ["--resolver", "manager", "--input", input_path, "--output", output_dir]
    if only_build_tool:
        args.extend(["--ecosystem", build_tool])
    else:
        args.extend(["--managers", ",".join([build_tool, *other_build_tools])])
    for attr, flag in _DA_RESOLVER_FLAGS:
        value = (options or {}).get(attr)
        if value:
            args.extend([flag, str(value)])
    if install:
        args.append("--install")
    return args


def toolbox_at_least(version_string: str, minimum: str) -> bool:
    """Whether ``--version`` output names ``minimum`` or later. Unreadable counts as yes."""
    match = re.search(r"(\d+\.\d+(?:\.\d+)*)", version_string)
    if not match:
        return True
    return packaging_version.parse(match.group(1)) >= packaging_version.parse(minimum)


def build_da_manifest_args(
    *,
    input_path: str,
    output_dir: str,
    ecosystem: Optional[str] = None,
    pin_resolver: bool = False,
) -> List[str]:
    """
    Build the argument list for a manifest scan (``fossid-toolbox da``
    without ``--pipeline``).

    Toolbox resolves coordinates from the manifests under ``input_path``.
    Toolbox applies ``--ecosystem`` to a single file only. ``limited_to_ecosystem``
    limits the scan of a folder.
    ``pin_resolver`` keeps settings from turning it into a build.
    """
    args = ["--resolver", "kb"] if pin_resolver else []
    args += [
        "--input",
        input_path,
        "--output",
        output_dir,
    ]
    if ecosystem:
        args.extend(["--ecosystem", ecosystem])
    return args


def build_da_pipeline_args(
    *,
    input_path: str,
    output_dir: str,
    ecosystem: Optional[str] = None,
    bazel_target: Optional[str] = None,
    bazel_path: Optional[str] = None,
    bazel_mode: Optional[str] = None,
    gradle_project: Optional[str] = None,
    maven_path: Optional[str] = None,
    gradle_path: Optional[str] = None,
    force_pipeline_build: bool = False,
    emit_source_files: bool = False,
) -> List[str]:
    """
    Build the argument list for ``fossid-toolbox da --pipeline``.

    Returns flags after the ``da`` subcommand. ``-c/--fossid-conf-path``
    is a Toolbox global and is applied by ``run_da_pipeline``, not here.
    """
    args = [
        "--pipeline",
        "--input",
        input_path,
        "--output",
        output_dir,
    ]
    values = {
        "ecosystem": ecosystem,
        "bazel_target": bazel_target,
        "bazel_path": bazel_path,
        "bazel_mode": bazel_mode,
        "gradle_project": gradle_project,
        "maven_path": maven_path,
        "gradle_path": gradle_path,
    }
    for attr, flag in _DA_PIPELINE_STRING_FLAGS:
        value = values.get(attr)
        if value is not None and value != "":
            args.extend([flag, str(value)])
    if force_pipeline_build:
        args.append("--force-pipeline-build")
    if emit_source_files:
        args.append("--emit-source-files")
    return args


def find_da_settings_file(input_path: str) -> Optional[str]:
    """
    Return the ``fossid-settings.toml`` at the root of ``input_path``.

    Only the root of a directory input is checked. Returns ``None`` when
    there is no such file, when it is not readable TOML, or when it sets a
    key, at any depth, that FDA does not accept from settings found in the
    scanned code (``da_host``, ``da_artifactory_*``, ``da_nexus_*``,
    ``da_private_repo_*``, ``da_resolver*``); those cases log a warning. Toolbox fails the
    run on an invalid ``-s`` file, so a broken one is never forwarded.
    """
    if not input_path or not os.path.isdir(input_path):
        return None
    candidate = os.path.join(input_path, DA_SETTINGS_NAME)
    if not os.path.isfile(candidate):
        return None
    try:
        with open(candidate, "rb") as f:
            document = tomllib.load(f)
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
        logger.warning("Ignoring %s: could not read it as TOML (%s)", candidate, e)
        return None
    restricted = sorted(
        {
            key
            for key in _toml_keys(document)
            if key in _UNTRUSTED_SETTINGS_KEYS or key.startswith(_UNTRUSTED_SETTINGS_PREFIXES)
        }
    )
    if restricted:
        logger.warning(
            "Ignoring %s: it sets %s, which is not accepted from settings "
            "found in the scanned code. Put connection settings in fossid.conf "
            "(--fossid-conf-path), and choose how dependencies are resolved with "
            "the command's options.",
            candidate,
            ", ".join(restricted),
        )
        return None
    return os.path.abspath(candidate)


def resolve_fossid_toolbox_path(configured: Optional[str]) -> str:
    """
    Return the path to the fossid-toolbox executable.

    If ``configured`` is set, it is used as-is. Otherwise ``fossid-toolbox``
    is resolved via the process environment PATH (``shutil.which``).
    """
    if configured:
        return configured
    resolved = shutil.which("fossid-toolbox")
    if not resolved:
        raise ValidationError(
            "fossid-toolbox not found in PATH. Install FossID Toolbox or "
            "pass --fossid-toolbox-path with the path to the executable."
        )
    return resolved


def find_toolbox(params: argparse.Namespace) -> Tuple[ToolboxWrapper, str]:
    """The Toolbox to use and its version, when it is recent enough."""
    toolbox = ToolboxWrapper(
        toolbox_path=resolve_fossid_toolbox_path(getattr(params, "fossid_toolbox_path", None)),
        timeout=str(getattr(params, "fossid_toolbox_timeout", 300)),
    )
    version = toolbox.get_version()
    toolbox.validate_toolbox_version(version)
    return toolbox, version


def make_hash_paths_relative(file_path: str, root: str) -> None:
    """
    Make the ``path`` of every entry in a .fossid file relative to ``root``.

    Lines that are not entries below ``root`` are kept as they are, so that
    ``validate_fossid_file`` reports them.
    """
    prefixes = tuple(
        prefix.replace(os.sep, "/").rstrip("/") + "/"
        for prefix in (os.path.abspath(root), os.path.realpath(root))
    )
    relative_file = f"{file_path}.relative"
    try:
        with (
            open(file_path, encoding="utf-8", errors="surrogateescape", newline="\n") as source,
            open(
                relative_file, "w", encoding="utf-8", errors="surrogateescape", newline="\n"
            ) as target,
        ):
            for line in source:
                target.write(_with_relative_path(line, prefixes))
        os.replace(relative_file, file_path)
    finally:
        with contextlib.suppress(FileNotFoundError):  # Moved when it succeeded.
            os.unlink(relative_file)


def _with_relative_path(line: str, prefixes: Tuple[str, ...]) -> str:
    try:
        entry = json.loads(line)
        path = entry["path"].replace("\\", "/") if os.sep == "\\" else entry["path"]
        prefix = next(prefix for prefix in prefixes if path.startswith(prefix))
    except (ValueError, KeyError, TypeError, AttributeError, StopIteration):
        return line
    entry["path"] = path[len(prefix) :]
    return json.dumps(entry, separators=(",", ":")) + "\n"


def validate_fossid_file(file_path: str) -> None:
    """
    Validate the encoding and schema of a pre-generated .fossid file.

    The file must be valid UTF-8.
    Each line must be a JSON object containing at minimum:
    - path (str): Relative file path
    - size (int): File size in bytes
    - hashes_ffm (list): Hash objects, each with format (int) and data (str)

    Args:
        file_path: Path to the .fossid file to validate

    Raises:
        ValidationError: If the file is not UTF-8, is empty, or has invalid
            schema
    """
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            lines = f.readlines()
    except UnicodeDecodeError as e:
        raise ValidationError(
            f"The .fossid file '{file_path}' is not valid UTF-8 "
            f"(byte {e.start}: {e.reason}). Re-generate it with "
            f"fossid-toolbox or re-encode it as UTF-8."
        ) from e
    except Exception as e:
        raise ValidationError(f"Failed to read .fossid file '{file_path}': {e}") from e

    if not lines or all(line.strip() == "" for line in lines):
        raise ValidationError(f"The .fossid file '{file_path}' is empty.")

    required_fields = {"path": str, "size": int, "hashes_ffm": list}

    for line_num, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line:
            continue

        try:
            entry = json.loads(line)
        except json.JSONDecodeError as e:
            raise ValidationError(
                f"Invalid JSON on line {line_num} of " f"'{file_path}': {e}"
            ) from e

        if not isinstance(entry, dict):
            raise ValidationError(f"Line {line_num} of '{file_path}' is not a JSON object.")

        for field, expected_type in required_fields.items():
            if field not in entry:
                raise ValidationError(
                    f"Line {line_num} of '{file_path}' is missing " f"required field '{field}'."
                )
            if not isinstance(entry[field], expected_type):
                raise ValidationError(
                    f"Line {line_num} of '{file_path}': '{field}' must "
                    f"be {expected_type.__name__}."
                )

        for i, hash_entry in enumerate(entry["hashes_ffm"]):
            if not isinstance(hash_entry, dict):
                raise ValidationError(
                    f"Line {line_num} of '{file_path}': " f"'hashes_ffm[{i}]' must be an object."
                )
            if "format" not in hash_entry or "data" not in hash_entry:
                raise ValidationError(
                    f"Line {line_num} of '{file_path}': "
                    f"'hashes_ffm[{i}]' must have 'format' and "
                    f"'data' fields."
                )

    non_empty = sum(1 for line in lines if line.strip())
    logger.info(f"Validated .fossid file '{file_path}': {non_empty} entries.")


class ToolboxWrapper:
    """
    A class to interact with FossID Toolbox.

    Attributes:
        toolbox_path (str): Path to the FossID Toolbox executable
        timeout (str): Timeout for Toolbox subprocesses in seconds
    """

    def __init__(self, toolbox_path: str, timeout: str = "300"):
        """
        Initialize ToolboxWrapper.

        Args:
            toolbox_path: Path to the fossid-toolbox executable
            timeout: Timeout in seconds (default: "300")

        Raises:
            FileSystemError: If toolbox_path doesn't exist or isn't executable
        """
        self.toolbox_path = toolbox_path
        self.timeout = timeout

        # Validate CLI path exists and is executable
        if not os.path.exists(toolbox_path):
            raise FileSystemError(f"FossID Toolbox not found at path: {toolbox_path}")
        if not os.access(toolbox_path, os.X_OK):
            raise FileSystemError(f"FossID Toolbox not executable: {toolbox_path}")

        logger.debug(
            f"ToolboxWrapper initialized with toolbox_path={toolbox_path}, " f"timeout={timeout}"
        )

    def get_version(self) -> str:
        """
        Get Toolbox version.

        Returns:
            str: Version from "fossid-toolbox --version"

        Raises:
            ProcessError: If toolbox execution fails
        """
        args = [self.toolbox_path, "--version"]
        logger.debug(f"Getting Toolbox version with: {' '.join(args)}")

        try:
            result = subprocess.check_output(
                args, stderr=subprocess.STDOUT, timeout=int(self.timeout)
            )
            version = result.decode("utf-8").strip()
            logger.debug("FossID Toolbox version: %s", version)
            return version
        except subprocess.TimeoutExpired as e:
            error_msg = f"Toolbox version check timed out after " f"{self.timeout} seconds"
            logger.error(error_msg)
            raise ProcessError(error_msg) from e
        except (PermissionError, OSError) as e:
            # Raised when the file cannot be executed at all, e.g. it is
            # missing the execute bit or is not a runnable binary.
            error_msg = (
                f"Could not run FossID Toolbox at '{self.toolbox_path}': {e}. "
                f"Ensure the file is executable and that it points to a "
                f"valid fossid-toolbox binary."
            )
            logger.error(error_msg)
            raise ProcessError(error_msg) from e
        except subprocess.CalledProcessError as e:
            # A negative return code means the process was killed by a signal
            # (for example -9 = SIGKILL), which usually indicates the binary
            # could not actually run.
            error_msg = (
                f"Toolbox version check failed: FossID Toolbox at "
                f"'{self.toolbox_path}' exited with code {e.returncode}. "
                f"Ensure the file is executable and points to a valid "
                f"fossid-toolbox binary."
            )
            logger.error(error_msg)
            raise ProcessError(error_msg) from e
        except Exception as e:
            error_msg = f"Unexpected error getting Toolbox version: {e}"
            logger.error(error_msg)
            raise ProcessError(error_msg) from e

    def supports_project_settings(self) -> bool:
        """
        Whether this Toolbox's ``da`` accepts ``--project-settings``.

        Read from ``fossid-toolbox da --help``; any failure counts as no.
        """
        try:
            result = subprocess.run(
                [self.toolbox_path, "da", "--help"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=int(self.timeout),
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as e:
            logger.debug("Could not read 'da --help' from Toolbox: %s", e)
            return False
        return "--project-settings" in (result.stdout or "") + (result.stderr or "")

    def validate_toolbox_version(
        self,
        version_string: str,
        minimum: str = MINIMUM_TOOLBOX_VERSION,
    ) -> None:
        """
        Validate that the Toolbox version is supported by this agent.

        Parses the version number out of the raw ``--version`` output
        (for example "FossID Toolbox version 1.7.11") and compares it
        against the minimum supported version using semantic version
        ordering.

        Args:
            version_string: Raw version output from get_version()
            minimum: Minimum supported version (defaults to
                MINIMUM_TOOLBOX_VERSION)

        Raises:
            ProcessError: If the detected version is below the minimum
        """
        match = re.search(r"(\d+\.\d+(?:\.\d+)*)", version_string)
        if not match:
            logger.warning(
                f"Could not parse Toolbox version from '{version_string}'. "
                f"Proceeding without a version compatibility check."
            )
            return

        detected = match.group(1)
        try:
            parsed_version = packaging_version.parse(detected)
            min_version = packaging_version.parse(minimum)
        except packaging_version.InvalidVersion:
            logger.warning(
                f"Could not parse Toolbox version '{detected}'. "
                f"Proceeding without a version compatibility check."
            )
            return

        if parsed_version < min_version:
            from workbench_agent import __version__

            error_msg = (
                f"FossID Toolbox {detected} is not supported. Workbench Agent "
                f"CE {__version__} requires Toolbox {minimum} or later. "
                f"Please download a newer version of Toolbox."
            )
            logger.error(error_msg)
            raise ProcessError(error_msg)

        logger.debug(f"Toolbox {detected} satisfies minimum supported " f"version {minimum}")

    def generate_hashes(
        self,
        path: str,
        run_dependency_analysis: bool = False,
        enable_lac_extraction: bool = True,
    ) -> str:
        """
        Generate hashes using FossID Toolbox.

        Uses the FossID Toolbox hash command to generate signatures
        for the given path. The output is redirected to a temporary file.

        Args:
            path: Path of the code to generate hashes for
            run_dependency_analysis: Whether to enable manifest
                generation for dependency analysis (default: False)
            enable_lac_extraction: Whether to enable License and Copyright
                (LAC) extraction during hashing (default: True)

        Returns:
            str: Path to temporary .fossid file containing generated
                 hashes and signatures

        Raises:
            FileSystemError: If the input path doesn't exist
            ProcessError: If toolbox execution fails
        """
        if not os.path.exists(path):
            raise FileSystemError(f"Scan path does not exist: {path}")

        # Securely allocate the output file in the system temp dir.
        try:
            fd, temporary_file_path = tempfile.mkstemp(
                prefix="blind_scan_result_", suffix=".fossid"
            )
            os.close(fd)
        except OSError as e:
            raise FileSystemError(f"Failed to create temporary hash file: {e}") from e

        logger.info(f"Hashing path: {path}")
        logger.debug(f"Temporary file will be created at: {temporary_file_path}")

        # Build fossid-toolbox hash command
        # Format: fossid-toolbox hash [OPTIONS] <PATHS>...
        cmd_args = [self.toolbox_path, "hash"]  # Hash command

        if run_dependency_analysis:
            # Enable manifest for dependency analysis
            cmd_args.append("--enable-manifest=true")
            logger.debug("Manifest capture enabled for dependency analysis")

        if enable_lac_extraction:
            # Enable License and Copyright (LAC) extraction
            cmd_args.append("--enable-la")
            logger.debug("LAC extraction enabled")

        cmd_args.append(path)  # Path to scan (must be last)
        logger.debug(f"Executing fossid-toolbox hash command: {' '.join(cmd_args)}")

        try:
            # Execute command and redirect output to temporary file.
            # Use binary mode for the file because subprocess writes the
            # child's raw bytes via the underlying file descriptor and
            # bypasses Python's text-mode wrapper. Decode stderr explicitly
            # as UTF-8 with replacement so a non-UTF-8 byte in a diagnostic
            # message can't crash the parent on a non-UTF-8 system locale.
            with open(temporary_file_path, "wb") as outfile:
                result = subprocess.run(
                    cmd_args,
                    stdout=outfile,
                    stderr=subprocess.PIPE,
                    encoding="utf-8",
                    errors="replace",
                    timeout=int(self.timeout),
                    check=False,  # We handle return code manually
                )

            if result.returncode != 0:
                error_msg = (
                    f"Toolbox hash generation failed with exit code "
                    f"{result.returncode}: {result.stderr}"
                )
                logger.error(error_msg)
                cleanup_temp_path(temporary_file_path)
                raise ProcessError(error_msg)

            # Verify temporary file was created and has content
            if not os.path.exists(temporary_file_path):
                raise ProcessError(f"Temporary file was not created: " f"{temporary_file_path}")

            file_size = os.path.getsize(temporary_file_path)
            if file_size == 0:
                logger.warning("Hash generation completed but generated empty file.")
            else:
                logger.info(
                    f"Hash generation completed successfully. "
                    f"Generated {file_size} bytes of signature data."
                )

            return temporary_file_path

        except KeyboardInterrupt:
            cleanup_temp_path(temporary_file_path)
            raise
        except subprocess.TimeoutExpired as e:
            error_msg = f"Hash generation timed out after {self.timeout} seconds"
            logger.error(error_msg)
            cleanup_temp_path(temporary_file_path)
            raise ProcessError(error_msg) from e
        except Exception as e:
            error_msg = f"Unexpected error during hash generation: {e}"
            logger.error(error_msg)
            logger.debug(traceback.format_exc())
            cleanup_temp_path(temporary_file_path)
            raise ProcessError(error_msg) from e

    def run_da_pipeline(
        self,
        *,
        input_path: str,
        ecosystem: Optional[str] = None,
        bazel_target: Optional[str] = None,
        bazel_path: Optional[str] = None,
        bazel_mode: Optional[str] = None,
        gradle_project: Optional[str] = None,
        maven_path: Optional[str] = None,
        gradle_path: Optional[str] = None,
        force_pipeline_build: bool = False,
        emit_source_files: bool = False,
        fossid_conf_path: Optional[str] = None,
        project_settings_path: Optional[str] = None,
        timeout: Optional[int] = None,
    ) -> DaPipelineResult:
        """
        Run ``fossid-toolbox da --pipeline`` and return the report path.

        With ``emit_source_files``, Toolbox also writes the first-party
        source list for the KB scan; its path comes back as
        ``DaPipelineResult.sources_path``.

        A temporary output directory is created for the report. Callers
        own cleanup of ``DaPipelineResult.output_dir``.
        """
        output_dir = tempfile.mkdtemp(prefix="workbench_agent_da_")
        args = build_da_pipeline_args(
            input_path=input_path,
            output_dir=output_dir,
            ecosystem=ecosystem,
            bazel_target=bazel_target,
            bazel_path=bazel_path,
            bazel_mode=bazel_mode,
            gradle_project=gradle_project,
            maven_path=maven_path,
            gradle_path=gradle_path,
            force_pipeline_build=force_pipeline_build,
            emit_source_files=emit_source_files,
        )
        return self._execute_da(
            args,
            output_dir=output_dir,
            fossid_conf_path=fossid_conf_path,
            project_settings_path=project_settings_path,
            timeout=timeout,
            emit_source_files=emit_source_files,
            mode_label="pipeline",
            input_path=input_path,
        )

    def run_da_resolver(
        self,
        *,
        input_path: str,
        build_tool: str,
        only_build_tool: bool,
        other_build_tools: Sequence[str] = (),
        install: bool = False,
        options: Optional[Dict[str, Any]] = None,
        fossid_conf_path: Optional[str] = None,
        project_settings_path: Optional[str] = None,
        timeout: Optional[int] = None,
    ) -> DaPipelineResult:
        """
        Run ``fossid-toolbox da --resolver manager`` and return the report.

        A build tool that fails does not fail this run: Toolbox records a
        ``manager_resolution_failed`` issue. Callers own cleanup of
        ``DaPipelineResult.output_dir``.
        """
        output_dir = tempfile.mkdtemp(prefix="workbench_agent_da_")
        args = build_da_resolver_args(
            input_path=input_path,
            output_dir=output_dir,
            build_tool=build_tool,
            only_build_tool=only_build_tool,
            other_build_tools=other_build_tools,
            install=install,
            options=options,
        )
        return self._execute_da(
            args,
            output_dir=output_dir,
            fossid_conf_path=fossid_conf_path,
            project_settings_path=project_settings_path,
            timeout=timeout,
            emit_source_files=False,
            mode_label="build tool",
            input_path=input_path,
        )

    def run_da_import_search(
        self,
        *,
        input_path: str,
        settings_path: str,
        fossid_conf_path: Optional[str] = None,
        timeout: Optional[int] = None,
    ) -> DaPipelineResult:
        """
        Run ``fossid-toolbox da`` with ``settings_path`` only, to name imported packages.

        Callers own cleanup of ``DaPipelineResult.output_dir``.
        """
        output_dir = tempfile.mkdtemp(prefix="workbench_agent_da_")
        return self._execute_da(
            ["--input", input_path, "--output", output_dir],
            output_dir=output_dir,
            fossid_conf_path=fossid_conf_path,
            project_settings_path=None,
            timeout=timeout,
            emit_source_files=False,
            mode_label="import search",
            input_path=input_path,
            settings_path=settings_path,
            announce="Searching source imports with Toolbox...",
        )

    def run_da_manifest_scan(
        self,
        *,
        input_path: str,
        ecosystem: Optional[str] = None,
        pin_resolver: bool = False,
        fossid_conf_path: Optional[str] = None,
        project_settings_path: Optional[str] = None,
        timeout: Optional[int] = None,
    ) -> DaPipelineResult:
        """
        Run ``fossid-toolbox da`` without ``--pipeline`` and return the report.

        Manifest resolution covers every ecosystem Toolbox DA supports.
        No first-party sidecar is written. Callers own cleanup of
        ``DaPipelineResult.output_dir``.
        """
        output_dir = tempfile.mkdtemp(prefix="workbench_agent_da_")
        args = build_da_manifest_args(
            input_path=input_path,
            output_dir=output_dir,
            ecosystem=ecosystem,
            pin_resolver=pin_resolver,
        )
        return self._execute_da(
            args,
            output_dir=output_dir,
            fossid_conf_path=fossid_conf_path,
            project_settings_path=project_settings_path,
            timeout=timeout,
            emit_source_files=False,
            mode_label="manifest",
            input_path=input_path,
        )

    def _execute_da(
        self,
        args: List[str],
        *,
        output_dir: str,
        fossid_conf_path: Optional[str],
        project_settings_path: Optional[str],
        timeout: Optional[int],
        emit_source_files: bool,
        mode_label: str,
        input_path: str,
        settings_path: Optional[str] = None,
        announce: str = "Scanning Project with Toolbox Dependency Analysis...",
    ) -> DaPipelineResult:
        """
        Run ``fossid-toolbox da`` and return the written report.

        A ``fossid-settings.toml`` at the root of ``input_path`` is passed
        with ``-s`` so its settings (dependency scopes and other ``da_*``
        keys) apply to the run. ``project_settings_path`` (a Workbench
        project's DA settings) is passed with ``--project-settings``; FDA
        applies it before the ``-s`` overlay, so the repository file wins.
        ``settings_path`` replaces the repository file.
        """
        if settings_path is None:
            settings_path = find_da_settings_file(input_path)
            if settings_path:
                logger.debug("Applying FDA settings from %s", settings_path)
                print("Applied local FDA settings file.")
        cmd = [self.toolbox_path]
        if fossid_conf_path:
            cmd.extend(["-c", fossid_conf_path])
        cmd.append("da")
        if project_settings_path:
            cmd.extend(["--project-settings", project_settings_path])
        if settings_path:
            cmd.extend(["-s", settings_path])
        cmd.extend(args)

        run_timeout = timeout if timeout is not None else int(self.timeout)
        logger.debug("Running Toolbox DA %s: %s", mode_label, " ".join(cmd))
        print(announce)

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=run_timeout,
                check=False,
            )
        except KeyboardInterrupt:
            shutil.rmtree(output_dir, ignore_errors=True)
            raise
        except subprocess.TimeoutExpired as e:
            shutil.rmtree(output_dir, ignore_errors=True)
            raise ProcessTimeoutError(
                f"Toolbox DA {mode_label} scan timed out after {run_timeout} seconds"
            ) from e
        except OSError as e:
            shutil.rmtree(output_dir, ignore_errors=True)
            raise ProcessError(f"Failed to run FossID Toolbox at '{self.toolbox_path}': {e}") from e

        if result.stdout:
            logger.debug("Toolbox DA stdout:\n%s", result.stdout)
        if result.stderr:
            logger.debug("Toolbox DA stderr:\n%s", result.stderr)

        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "").strip()
            shutil.rmtree(output_dir, ignore_errors=True)
            raise ProcessError(
                f"Toolbox DA {mode_label} scan failed with exit code {result.returncode}"
                + (f": {detail}" if detail else "")
            )

        report_path = os.path.join(output_dir, DA_REPORT_NAME)
        if not os.path.isfile(report_path):
            shutil.rmtree(output_dir, ignore_errors=True)
            raise ProcessError(
                f"Toolbox DA {mode_label} scan completed but {DA_REPORT_NAME} was "
                f"not written under {output_dir}"
            )

        sources_path = os.path.join(output_dir, DA_SOURCES_NAME) if emit_source_files else None

        logger.debug("Toolbox DA %s scan wrote %s", mode_label, report_path)
        return DaPipelineResult(
            report_path=report_path,
            output_dir=output_dir,
            sources_path=sources_path,
        )
