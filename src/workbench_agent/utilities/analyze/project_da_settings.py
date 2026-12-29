"""
Workbench project Dependency Analysis settings for ``analyze``.

Workbench stores a project's DA settings as a delta: only the values the
user changed on Project Settings -> Dependency Analysis
(``projects.get_fda_settings``). At scan time Workbench writes that delta
into its FDA settings template and passes the file to the analyzer with
``--project-settings``.

``analyze`` does the same before its local Toolbox run, but without the
template: FDA reads a catalog that holds only the overridden blocks and
resolves language and package-manager ids itself. Secret values come back
masked from the API, so they are left out; credentials for a local run
belong in fossid.conf or FDA's environment variables.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import shutil
import tempfile
import tomllib
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

from workbench_agent.api.exceptions import (
    ApiError,
    NetworkError,
    ProjectNotFoundError,
)
from workbench_agent.services.resolver_service import ResolverService
from workbench_agent.utilities.analyze.first_party import parse_exclude_names

if TYPE_CHECKING:
    from workbench_agent.api import WorkbenchClient

logger = logging.getLogger("workbench-agent")

#: What Workbench returns in place of a stored secret.
SECRET_MASK = "********"
PROJECT_SETTINGS_FILE = "fda-settings.toml"


@dataclass
class ProjectDaSettings:
    """A project-settings file written for one Toolbox run."""

    path: str
    directory: str


_NODE_MODULES_KEY = "da_allow_node_modules_processing"
_NODE_MODULES_BLOCK = f'[[setting]]\nkey = "{_NODE_MODULES_KEY}"\nvalue = "1"\n'


def _text(value: Any) -> str:
    """A delta value as a string; ``None`` means not set."""
    return "" if value is None else str(value)


def _toml_string(value: Any) -> str:
    """A TOML basic string. JSON string escapes are valid TOML escapes."""
    return json.dumps(str(value))


def _string_map(value: Any) -> Dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {str(k): _text(v) for k, v in value.items()}


def _settings_blocks(
    table: str,
    settings: Dict[str, str],
    indent: str,
    location: str,
    skipped: List[str],
) -> List[str]:
    lines: List[str] = []
    for key, value in settings.items():
        if value == "":
            continue
        if value == SECRET_MASK:
            skipped.append(f"{location}{key}")
            continue
        lines.extend(
            [
                f"{indent}[[{table}]]",
                f"{indent}key = {_toml_string(key)}",
                f"{indent}value = {_toml_string(value)}",
                "",
            ]
        )
    return lines


def render_project_settings(delta: Dict[str, Any]) -> Tuple[Optional[str], List[str]]:
    """
    Render a Workbench settings delta as an FDA project-settings catalog.

    Returns ``(toml_text, skipped_secret_keys)``. ``toml_text`` is ``None``
    when the delta overrides nothing that can be applied.
    """
    skipped: List[str] = []
    lines: List[str] = [
        "# Project Dependency Analysis settings from FossID Workbench",
        "",
    ]
    applied = False

    top = _settings_blocks("setting", _string_map(delta.get("settings")), "", "", skipped)
    if top:
        applied = True
        lines.extend(top)

    languages = delta.get("languages")
    if isinstance(languages, dict):
        for lang_id, language in languages.items():
            if not isinstance(language, dict):
                continue
            block: List[str] = []
            enabled = _text(language.get("enabled"))
            block.extend(
                _settings_blocks(
                    "language.setting",
                    _string_map(language.get("settings")),
                    "  ",
                    f"{lang_id}.",
                    skipped,
                )
            )
            managers = language.get("managers")
            if isinstance(managers, dict):
                for manager_id, manager in managers.items():
                    if not isinstance(manager, dict):
                        continue
                    m_enabled = _text(manager.get("enabled"))
                    m_settings = _settings_blocks(
                        "language.ecosystem.setting",
                        _string_map(manager.get("settings")),
                        "    ",
                        f"{lang_id}.{manager_id}.",
                        skipped,
                    )
                    if m_enabled == "" and not m_settings:
                        continue
                    block.extend(
                        [
                            "  [[language.ecosystem]]",
                            f"  id = {_toml_string(manager_id)}",
                            f"  enabled = {_toml_string(m_enabled)}",
                            "",
                        ]
                    )
                    block.extend(m_settings)
            if enabled == "" and not block:
                continue
            applied = True
            lines.extend(
                [
                    "[[language]]",
                    f"id = {_toml_string(lang_id)}",
                    f"enabled = {_toml_string(enabled)}",
                    "",
                ]
            )
            lines.extend(block)

    if not applied:
        return None, skipped
    return "\n".join(lines).rstrip() + "\n", skipped


def find_orphan_node_modules(
    project_path: str, user_excludes: Optional[object] = None
) -> List[str]:
    """
    ``node_modules`` folders to read, because no manifest names what they hold.

    Empty as soon as one of them has a ``package.json`` next to it. The FDA setting
    covers the whole project, and there it only makes the analysis much slower.
    """
    excluded = parse_exclude_names(user_excludes)
    found: List[str] = []
    for root, dirs, files in os.walk(project_path):
        if "node_modules" in dirs and "node_modules" not in excluded:
            if "package.json" in files:
                return []
            found.append(os.path.relpath(os.path.join(root, "node_modules"), project_path))
        dirs[:] = [
            name for name in dirs if name not in (".git", "node_modules") and name not in excluded
        ]
    return sorted(found)


def read_node_modules(settings: Optional[ProjectDaSettings]) -> Optional[ProjectDaSettings]:
    """
    Add the FDA setting that reads ``node_modules`` to the project settings of this run.

    A value set in the Workbench project is kept, and the local settings file wins
    over both.
    """
    if settings is None:
        return _write_project_settings(_NODE_MODULES_BLOCK)
    with open(settings.path, encoding="utf-8") as f:
        text = f.read()
    if not _sets_key(tomllib.loads(text), _NODE_MODULES_KEY):
        with open(settings.path, "a", encoding="utf-8") as f:
            f.write(f"\n{_NODE_MODULES_BLOCK}")
    return settings


def _sets_key(table: Any, key: str) -> bool:
    """Whether a settings file sets ``key``, in any shape that FDA accepts."""
    if isinstance(table, list):
        return any(_sets_key(entry, key) for entry in table)
    if not isinstance(table, dict):
        return False
    return (
        key in table
        or table.get("key") == key
        or any(_sets_key(value, key) for value in table.values())
    )


def _write_project_settings(text: str) -> ProjectDaSettings:
    directory = tempfile.mkdtemp(prefix="workbench_agent_fda_settings_")
    path = os.path.join(directory, PROJECT_SETTINGS_FILE)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
    except (Exception, KeyboardInterrupt):
        shutil.rmtree(directory, ignore_errors=True)
        raise
    return ProjectDaSettings(path=path, directory=directory)


def _lookup_project_code(client: "WorkbenchClient", params: argparse.Namespace) -> Optional[str]:
    """The target project's code, or None when it does not exist yet."""
    try:
        return ResolverService(client.projects, client.scans).find_project(
            name=getattr(params, "project_name", None),
            code=getattr(params, "project_code", None),
        )
    except ProjectNotFoundError:
        return None


def prepare_project_da_settings(
    client: "WorkbenchClient",
    params: argparse.Namespace,
) -> Optional[ProjectDaSettings]:
    """
    Fetch the target project's DA settings and write them for Toolbox.

    Returns ``None`` when there is nothing to apply: the project does not
    exist yet, has no saved settings, or the settings cannot be fetched
    (logged as a warning; the analysis continues on Toolbox defaults).
    Callers own cleanup of ``ProjectDaSettings.directory``.
    """
    try:
        project_code = _lookup_project_code(client, params)
    except (ApiError, NetworkError) as e:
        logger.warning("Could not look up the project for its DA settings: %s", e)
        return None
    if not project_code:
        logger.debug("Project not found yet; no project DA settings to apply.")
        return None

    try:
        data = client.projects.get_fda_settings(project_code)
    except (ApiError, NetworkError, ProjectNotFoundError) as e:
        logger.warning(
            "Could not fetch DA settings for project '%s'; continuing without them: %s",
            project_code,
            e,
        )
        return None

    if not data.get("has_saved_config"):
        if data.get("legacy_flat_file"):
            logger.warning(
                "Project '%s' uses an older DA settings file that the API does not "
                "return; re-save Project Settings -> Dependency Analysis in Workbench "
                "to apply it here.",
                project_code,
            )
        else:
            logger.debug("Project '%s' has no saved DA settings.", project_code)
        return None

    for key in data.get("dropped_keys") or []:
        logger.debug("Workbench dropped stored DA setting '%s' (not in its template).", key)

    delta = data.get("delta")
    if not isinstance(delta, dict):
        logger.warning("Project '%s' returned DA settings in an unexpected shape.", project_code)
        return None

    text, skipped = render_project_settings(delta)
    if skipped:
        logger.warning(
            "Project DA settings: skipped %s (Workbench does not return secret "
            "values; set them in fossid.conf or FDA environment variables).",
            ", ".join(skipped),
        )
    if text is None:
        logger.debug("Project '%s' DA settings override nothing applicable.", project_code)
        return None

    settings = _write_project_settings(text)
    logger.debug(
        "Project DA settings for '%s' written to %s:\n%s", project_code, settings.path, text
    )
    return settings
