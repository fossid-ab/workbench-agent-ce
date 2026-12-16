"""Tests for workbench_agent.api.base_api.BaseAPI."""

import json
from unittest.mock import MagicMock

import pytest
import requests  # type: ignore[import-untyped]

from workbench_agent.api.base_api import (
    CONNECT_TIMEOUT,
    DEFAULT_TIMEOUT,
    GIT_TIMEOUT,
    LONG_TIMEOUT,
    BaseAPI,
    default_timeout,
)
from workbench_agent.api.exceptions import (
    ApiError,
    AuthenticationError,
    NetworkError,
)


# --- Fixtures ---
@pytest.fixture
def mock_session(mocker):
    mock_sess = mocker.MagicMock(spec=requests.Session)
    mock_sess.post = mocker.MagicMock()
    mocker.patch("requests.Session", return_value=mock_sess)
    return mock_sess


@pytest.fixture
def api_base_inst(mock_session):
    """Create an BaseAPI instance with a properly mocked session."""
    # Create a new instance
    api_base = BaseAPI(
        api_url="http://dummy.com/api.php",
        api_user="testuser",
        api_token="testtoken",
    )
    # Replace the session with our mock
    api_base.session = mock_session
    return api_base


# --- Test BaseAPI init ---
def test_api_base_init_url_fix():
    api_base = BaseAPI(api_url="http://dummy.com", api_user="user", api_token="token")
    assert api_base.api_url == "http://dummy.com/api.php"


def test_api_base_init_url_correct():
    api_base = BaseAPI(
        api_url="http://dummy.com/api.php",
        api_user="user",
        api_token="token",
    )
    assert api_base.api_url == "http://dummy.com/api.php"


# --- Test _send_request ---
def test_send_request_success(api_base_inst, mock_session):
    mock_response = MagicMock(spec=requests.Response)
    mock_response.status_code = 200
    mock_response.headers = {"content-type": "application/json"}
    mock_response.json.return_value = {
        "status": "1",
        "data": {"key": "value"},
    }
    mock_session.post.return_value = mock_response
    payload = {"group": "test", "action": "test"}
    result = api_base_inst._send_request(payload)
    mock_session.post.assert_called_once()
    assert result == {"status": "1", "data": {"key": "value"}}


def test_send_request_masks_api_key_in_debug_logs(api_base_inst, mock_session, caplog):
    mock_response = MagicMock(spec=requests.Response)
    mock_response.status_code = 200
    mock_response.headers = {"content-type": "application/json"}
    mock_response.text = '{"status": "1", "data": {"key": "server-echoed-token"}}'
    mock_response.json.return_value = {
        "status": "1",
        "data": {"key": "server-echoed-token"},
    }
    mock_session.post.return_value = mock_response
    payload = {"group": "test", "action": "test"}

    with caplog.at_level("DEBUG", logger="workbench-agent"):
        api_base_inst._send_request(payload)

    sent_body = mock_session.post.call_args.kwargs["data"]
    assert '"key": "testtoken"' in sent_body
    assert "testtoken" not in caplog.text
    assert "server-echoed-token" not in caplog.text
    assert "***" in caplog.text


def test_send_request_masks_api_key_in_api_error_log(api_base_inst, mock_session, caplog):
    mock_response = MagicMock(spec=requests.Response)
    mock_response.status_code = 200
    mock_response.headers = {"content-type": "application/json"}
    mock_response.text = '{"status": "0", "error": "A generic failure"}'
    mock_response.json.return_value = {
        "status": "0",
        "error": "A generic failure",
    }
    mock_session.post.return_value = mock_response
    payload = {"group": "test", "action": "fail"}

    with caplog.at_level("DEBUG", logger="workbench-agent"):
        with pytest.raises(ApiError, match="A generic failure"):
            api_base_inst._send_request(payload)

    assert "testtoken" not in caplog.text
    assert "***" in caplog.text


def test_send_request_api_error(api_base_inst, mock_session):
    mock_response = MagicMock(spec=requests.Response)
    mock_response.status_code = 200
    mock_response.headers = {"content-type": "application/json"}
    mock_response.json.return_value = {
        "status": "0",
        "error": "A generic failure",
    }  # API error status
    mock_session.post.return_value = mock_response
    payload = {"group": "test", "action": "fail"}
    with pytest.raises(ApiError, match="A generic failure"):
        api_base_inst._send_request(payload)


def test_send_request_network_error(api_base_inst, mock_session):
    mock_session.post.side_effect = requests.exceptions.ConnectionError("Failed to connect")
    payload = {"group": "test", "action": "connectfail"}
    with pytest.raises(NetworkError, match="Connection error:"):
        api_base_inst._send_request(payload)


def test_send_request_timeout(api_base_inst, mock_session):
    mock_session.post.side_effect = requests.exceptions.Timeout("Request timed out")
    payload = {"group": "projects", "action": "create"}
    with pytest.raises(NetworkError, match="did not respond within 120 seconds") as exc_info:
        api_base_inst._send_request(payload)
    assert "may still complete the request" in str(exc_info.value)


def test_send_request_timeout_on_read_only_action(api_base_inst, mock_session):
    mock_session.post.side_effect = requests.exceptions.ReadTimeout("Request timed out")
    with pytest.raises(NetworkError, match="within 15 seconds") as exc_info:
        api_base_inst._send_request({"group": "internal", "action": "getConfig"}, timeout=15)
    assert "may still complete" not in str(exc_info.value)


def test_send_request_connect_timeout(api_base_inst, mock_session):
    mock_session.post.side_effect = requests.exceptions.ConnectTimeout("no route")
    with pytest.raises(NetworkError, match="Could not connect to Workbench within 10 seconds"):
        api_base_inst._send_request({"group": "scans", "action": "run"})


@pytest.mark.parametrize(
    "timeout, expected",
    [(None, (CONNECT_TIMEOUT, DEFAULT_TIMEOUT)), (5, (5, 5)), (1800, (CONNECT_TIMEOUT, 1800))],
)
def test_send_request_timeouts_sent(api_base_inst, mock_session, timeout, expected):
    mock_session.post.side_effect = requests.exceptions.ReadTimeout()
    with pytest.raises(NetworkError):
        api_base_inst._send_request({"group": "scans", "action": "check_status"}, timeout=timeout)
    assert mock_session.post.call_args.kwargs["timeout"] == expected


@pytest.mark.parametrize(
    "group, action, data, expected",
    [
        ("projects", "create", {}, DEFAULT_TIMEOUT),
        ("scans", "create", {"scan_name": "s"}, DEFAULT_TIMEOUT),
        ("scans", "create", {"git_repo_url": "https://example.com/r.git"}, GIT_TIMEOUT),
        ("scans", "update", {"git_repo_url": "https://example.com/r.git"}, GIT_TIMEOUT),
        ("scans", "download_content_from_git", {}, GIT_TIMEOUT),
        ("scans", "get_results", {}, LONG_TIMEOUT),
        ("scans", "get_files_under_policy_rule", {}, LONG_TIMEOUT),
        ("download", "download_report", {}, LONG_TIMEOUT),
    ],
)
def test_default_timeout(group, action, data, expected):
    assert default_timeout({"group": group, "action": action, "data": data}) == expected


def test_send_request_json_decode_error(api_base_inst, mock_session):
    mock_response = MagicMock(spec=requests.Response)
    mock_response.status_code = 200
    mock_response.headers = {"content-type": "application/json"}  # Claims JSON
    mock_response.text = "This is not JSON"
    mock_response.json.side_effect = json.JSONDecodeError("Expecting value", "This is not JSON", 0)
    mock_session.post.return_value = mock_response
    payload = {"group": "test", "action": "badjson"}
    with pytest.raises(ApiError, match="Invalid JSON response:"):
        api_base_inst._send_request(payload)


def test_send_request_sync_response(api_base_inst, mock_session):
    mock_response = MagicMock(spec=requests.Response)
    mock_response.status_code = 200
    mock_response.headers = {"content-type": "text/html"}
    mock_response.content = b"<html>Report Content</html>"
    mock_session.post.return_value = mock_response
    payload = {"group": "test", "action": "sync"}
    result = api_base_inst._send_request(payload)
    assert "_raw_response" in result
    assert result["_raw_response"] == mock_response


def test_send_request_http_error(api_base_inst, mock_session):
    mock_response = MagicMock(spec=requests.Response)
    mock_response.status_code = 401  # Unauthorized
    mock_response.headers = {}  # Add this line to avoid AttributeError
    mock_response.raise_for_status.side_effect = requests.exceptions.HTTPError(
        "401 Client Error", response=mock_response
    )
    mock_session.post.return_value = mock_response

    payload = {"group": "test", "action": "authfail"}
    try:
        api_base_inst._send_request(payload)
        pytest.fail("Expected AuthenticationError to be raised")
    except AuthenticationError as e:
        # This will pass if the exception is raised with the correct type
        assert "Invalid credentials or expired token" in str(e)


def test_send_request_git_repository_access_error(api_base_inst, mock_session):
    """Test detection of Git repository access errors."""
    mock_response = MagicMock(spec=requests.Response)
    mock_response.status_code = 200
    mock_response.headers = {"content-type": "application/json"}
    mock_response.json.return_value = {
        "status": "0",
        "error": "RequestData.Base.issues_while_parsing_request",
        "data": [
            {
                "code": "RequestData.Base.issue_with_executing_command",
                "message": (
                    "Field git_repo_url: there was an issue executing "
                    "command: timeout 200 git ls-remote "
                    "'https://github.com/fake/repo' 2>&1."
                ),
                "message_parameters": {
                    "fieldname": "git_repo_url",
                    "cmd": ("timeout 200 git ls-remote " "'https://github.com/fake/repo' 2>&1"),
                    "exitStatus": 128,
                    "out": (
                        "fatal: could not read Username for "
                        "'https://github.com': No such device or address"
                    ),
                },
            }
        ],
    }
    mock_session.post.return_value = mock_response

    payload = {
        "group": "scans",
        "action": "create",
        "data": {"git_repo_url": "https://github.com/fake/repo"},
    }

    with pytest.raises(ApiError) as exc_info:
        api_base_inst._send_request(payload)

    assert "RequestData.Base.issues_while_parsing_request" in str(exc_info.value)
    # The API error should contain the parsing issue message
