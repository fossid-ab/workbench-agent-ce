import json
import logging
import os
from typing import Optional, cast

import requests

from workbench_agent.api.exceptions import (
    ApiError,
    AuthenticationError,
    NetworkError,
)
from workbench_agent.api.utils.redaction import (
    redact_response_text,
    redact_sensitive_data,
)

logger = logging.getLogger("workbench-agent")

# Check if header logging is enabled via environment variable
LOG_HEADERS = os.getenv("WORKBENCH_AGENT_LOG_HEADERS", "").lower() in (
    "1",
    "true",
    "yes",
)

# Seconds to wait for a connection, and for Workbench to answer once connected.
# Most actions only read a little or queue background work, so they get the
# default. Keep LONG_TIMEOUT for actions that do heavy work before answering.
CONNECT_TIMEOUT = 10
DEFAULT_TIMEOUT = 120
GIT_TIMEOUT = 600
LONG_TIMEOUT = 1800

# Workbench contacts the Git server before it answers these: it allows
# 200 seconds per URL check, and lists refs when a download starts.
_GIT_ACTIONS = frozenset({("scans", "download_content_from_git")})
_GIT_URL_ACTIONS = frozenset({("scans", "create"), ("scans", "update")})

# Full listings, files, and work done on every file of a scan.
_LONG_ACTIONS = frozenset(
    {
        ("component_approval", "approval_request_generation"),
        ("components", "list_by_usage"),
        ("components", "list_components"),
        ("download", "download_report"),
        ("download", "licenses_policy_info"),
        ("files_and_folders", "get_folder_components_ranking"),
        ("files_and_folders", "get_folder_content"),
        ("files_and_folders", "get_folder_content_metrics"),
        ("files_and_folders", "get_folder_extensions_ranking"),
        ("files_and_folders", "mark_as_identified"),
        ("files_and_folders", "remove_component_identification"),
        ("files_and_folders", "set_identification_component"),
        ("files_and_folders", "set_identification_copyright"),
        ("files_and_folders", "unmark_as_identified"),
        ("projects", "generate_report"),
        ("projects", "get_all_scans"),
        ("projects", "get_policy_warnings_info"),
        ("projects", "get_project_components_and_approvals"),
        ("projects", "list_projects"),
        ("quick_scan", "scan_one_file"),
        ("scans", "generate_report"),
        ("scans", "get_dependency_analysis_results"),
        ("scans", "get_files_under_policy_rule"),
        ("scans", "get_folder_metrics"),
        ("scans", "get_pending_files"),
        ("scans", "get_policy_warnings_counter"),
        ("scans", "get_policy_warnings_info"),
        ("scans", "get_results"),
        ("scans", "get_scan_identified_components"),
        ("scans", "get_scan_identified_licenses"),
        ("scans", "list_scans"),
        ("scans", "notice_extract_download"),
        ("scans", "remove_uploaded_content"),
        ("vulnerabilities", "import_vulnerability_exploitability_from_scan"),
        ("vulnerabilities", "list_vulnerabilities"),
    }
)

# Actions that change nothing, so a timeout leaves nothing to check.
_READ_ONLY_PREFIXES = ("check_", "download_report", "get", "licenses_", "list_", "scan_one_")


def default_timeout(payload: dict) -> int:
    """Seconds to wait for the answer to this request."""
    action = (payload.get("group"), payload.get("action"))
    if action in _LONG_ACTIONS:
        return LONG_TIMEOUT
    if action in _GIT_ACTIONS:
        return GIT_TIMEOUT
    if action in _GIT_URL_ACTIONS and (payload.get("data") or {}).get("git_repo_url"):
        return GIT_TIMEOUT
    return DEFAULT_TIMEOUT


def _read_timeout_message(payload: dict, timeout: float) -> str:
    action = str(payload.get("action", ""))
    message = (
        f"Workbench did not respond within {timeout:g} seconds "
        f"({payload.get('group')}/{action})."
    )
    if not action.startswith(_READ_ONLY_PREFIXES):
        message += " It may still complete the request, so check Workbench before you retry."
    return message


class BaseAPI:
    """
    Base class for Workbench API interactions.
    Provides only essential API communication functionality.
    """

    def __init__(self, api_url: str, api_user: str, api_token: str):
        """
        Initialize the base Workbench API client with authentication details.

        Args:
            api_url: URL to the API endpoint
            api_user: API username
            api_token: API token/key
        """
        # Ensure the API URL ends with api.php
        if not api_url.endswith("/api.php"):
            self.api_url = api_url.rstrip("/") + "/api.php"
            logger.warning("API URL adjusted to: %s", self.api_url)
        else:
            self.api_url = api_url
        self.api_user = api_user
        self.api_token = api_token
        self.session = requests.Session()
        self.session.trust_env = False

    def _send_request(self, payload: dict, timeout: Optional[float] = None) -> dict:
        """
        Sends a POST request to the Workbench API.
        Handles expected non-JSON responses for synchronous operations.

        Args:
            payload: The request payload
            timeout: Seconds to wait for the answer; by default it depends on
                the action (see ``default_timeout``). Connecting never takes
                longer than ``CONNECT_TIMEOUT``.

        Returns:
            Dict with response data or a special _raw_response key for non-JSON
            responses

        Raises:
            NetworkError: For connection issues, timeouts, etc.
            AuthenticationError: For authentication failures
            ApiError: For API-level errors
        """
        headers = {
            "Accept": "*/*",
            "Content-Type": "application/json; charset=utf-8",
        }
        payload.setdefault("data", {})
        payload["data"]["username"] = self.api_user
        payload["data"]["key"] = self.api_token
        if timeout is None:
            timeout = default_timeout(payload)
        connect_timeout = min(CONNECT_TIMEOUT, timeout)

        req_body = json.dumps(payload)
        redacted_req_body = json.dumps(redact_sensitive_data(payload))
        logger.debug("API URL: %s", self.api_url)
        if LOG_HEADERS:
            logger.debug("Request Headers: %s", redact_sensitive_data(headers))
        logger.debug("Request Body: %s", redacted_req_body)

        try:
            response = self.session.post(
                self.api_url,
                headers=headers,
                data=req_body,
                timeout=(connect_timeout, timeout),
            )
            logger.debug("Response Status Code: %s", response.status_code)
            if LOG_HEADERS:
                logger.debug(
                    "Response Headers: %s",
                    redact_sensitive_data(dict(response.headers)),
                )
            # Log first part of text regardless of JSON success/failure
            response_text = response.text if hasattr(response, "text") else "(No text)"
            redacted_response_text = redact_response_text(
                response_text,
                self.api_token,
            )
            logger.debug(f"Response Text (first 500 chars): " f"{redacted_response_text[:500]}")

            # Handle authentication errors
            if response.status_code == 401:
                raise AuthenticationError("Invalid credentials or expired token")

            response.raise_for_status()

            content_type = response.headers.get("content-type", "").lower()
            if "application/json" in content_type:
                try:
                    parsed_json = response.json()
                    # Check for API-level errors indicated by status='0'
                    if isinstance(parsed_json, dict) and parsed_json.get("status") == "0":
                        error_msg = parsed_json.get("error", "Unknown API error")
                        logger.debug(
                            f"API returned status 0 JSON: {error_msg} | "
                            f"Payload: {redact_sensitive_data(payload)}"
                        )

                        is_invalid_type_probe = False
                        if (
                            payload.get("action") == "check_status"
                            and error_msg == "RequestData.Base.issues_while_parsing_request"
                            and isinstance(parsed_json.get("data"), list)
                            and len(parsed_json["data"]) > 0
                            and isinstance(parsed_json["data"][0], dict)
                            and parsed_json["data"][0].get("code")
                            == "RequestData.Base.field_not_valid_option"
                            and parsed_json["data"][0]
                            .get("message_parameters", {})
                            .get("fieldname")
                            == "type"
                        ):
                            is_invalid_type_probe = True
                            logger.debug(
                                "Detected 'invalid type option' error during " "check_status probe."
                            )

                        # Determine if this error is expected and non-fatal
                        # Domain clients interpret status "0" themselves
                        is_client_handled_status_zero = (
                            (
                                payload.get("group") == "projects"
                                and payload.get("action")
                                in (
                                    "get_information",
                                    "get_all_scans",
                                    "create",
                                    "update",
                                    "generate_report",
                                )
                            )
                            or (
                                payload.get("group") == "users"
                                and payload.get("action")
                                in (
                                    "get_information",
                                    "get_user_permissions_list",
                                )
                            )
                            or (
                                payload.get("group") == "scans"
                                and payload.get("action")
                                in (
                                    "get_information",
                                    "get_folder_metrics",
                                    "get_pending_files",
                                )
                            )
                            or (payload.get("group") == "components")
                            or (payload.get("group") == "files_and_folders")
                        )

                        if is_invalid_type_probe or is_client_handled_status_zero:
                            # Don't raise an exception for these expected cases
                            return parsed_json
                        else:
                            # For other status 0 cases, raise an exception
                            raise ApiError(
                                f"API Error: {error_msg}",
                                details=parsed_json,
                            )

                    return cast(dict, parsed_json)
                except (ValueError, TypeError) as e:
                    logger.error(f"Failed to parse JSON response: {e}")
                    raise ApiError(f"Invalid JSON response: {e}") from e
            else:
                # Handle non-JSON responses (like file downloads)
                logger.debug("Non-JSON response received " f"(Content-Type: {content_type})")
                return {"_raw_response": response}

        except requests.exceptions.ConnectTimeout as e:
            raise NetworkError(
                f"Could not connect to Workbench within {connect_timeout:g} seconds."
            ) from e
        except requests.exceptions.Timeout as e:
            raise NetworkError(_read_timeout_message(payload, timeout)) from e
        except requests.exceptions.ConnectionError as e:
            raise NetworkError(f"Connection error: {e}") from e
        except requests.exceptions.HTTPError as e:
            status_code = e.response.status_code if e.response is not None else None
            if status_code == 401:
                raise AuthenticationError("Invalid credentials or expired token") from e
            raise NetworkError(f"HTTP error {status_code}: {e}") from e
        except Exception as e:
            if isinstance(e, (ApiError, AuthenticationError, NetworkError)):
                raise
            raise NetworkError(f"Unexpected request error: {e}") from e
