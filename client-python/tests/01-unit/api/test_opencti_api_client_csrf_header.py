from unittest.mock import MagicMock, patch

import pytest

from pycti import OpenCTIApiClient

UPLOAD_QUERY = "mutation($file: Upload!) { uploadImport(file: $file) { id } }"


@pytest.fixture
def api_client():
    with patch.object(OpenCTIApiClient, "_setup_proxy_certificates"):
        client = OpenCTIApiClient(
            url="http://localhost:4000",
            token="test-token",
            ssl_verify=False,
            perform_health_check=False,
        )
        client.app_logger = MagicMock()
        return client


def sent_request(api_client, variables):
    response = MagicMock(status_code=200)
    response.json.return_value = {"data": {}}
    with patch.object(api_client.session, "post", return_value=response) as post:
        api_client.query(UPLOAD_QUERY, variables)
    return post.call_args.kwargs


def test_sends_the_preflight_header_on_a_multipart_upload(api_client):
    file = api_client.file("upload.json", "{}", "application/json")
    request = sent_request(api_client, {"file": file})
    assert request["files"]
    assert request["headers"]["apollo-require-preflight"] == "true"


def test_sends_the_preflight_header_on_a_multiple_files_upload(api_client):
    files = [
        api_client.file("first.json", "{}", "application/json"),
        api_client.file("second.json", "{}", "application/json"),
    ]
    request = sent_request(api_client, {"files": files})
    assert len(request["files"]) == 2
    assert request["headers"]["apollo-require-preflight"] == "true"


def test_does_not_send_the_preflight_header_on_a_json_request(api_client):
    request = sent_request(api_client, {"file": None})
    assert "json" in request
    assert "apollo-require-preflight" not in request["headers"]


def test_does_not_keep_the_preflight_header_for_the_next_requests(api_client):
    file = api_client.file("upload.json", "{}", "application/json")
    sent_request(api_client, {"file": file})
    assert "apollo-require-preflight" not in api_client.request_headers
