import json
import logging
import os
from typing import cast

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

    def _send_request(self, payload: dict, timeout: int = 1800) -> dict:
        """
        Sends a POST request to the Workbench API.
        Handles expected non-JSON responses for synchronous operations.

        Args:
            payload: The request payload
            timeout: Request timeout in seconds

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
                timeout=timeout,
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

        except requests.exceptions.Timeout as e:
            raise NetworkError(f"Request timeout after {timeout} seconds") from e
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
