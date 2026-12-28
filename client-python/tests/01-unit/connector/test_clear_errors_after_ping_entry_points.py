"""The entry point a connector starts with decides how its errors are cleared:
listen() and listen_stream() have no run to clear them before, so a ping
clears the errors it sent; the scheduled entry points reset them before
each run and leave the flag off."""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from pycti.connector.opencti_connector_helper import (
    ConnectorInfo,
    OpenCTIConnectorHelper,
)

HELPER_MODULE = "pycti.connector.opencti_connector_helper"


def _listen_helper():
    """The attributes listen() and listen_stream() read on OpenCTIConnectorHelper."""
    return SimpleNamespace(
        connector_info=ConnectorInfo(),
        opencti_token="token",
        opencti_url="http://localhost:4000",
        opencti_ssl_verify=False,
        config={},
        connector_config={},
        applicant_id="applicant-id",
        listen_protocol="AMQP",
        listen_protocol_api_ssl=False,
        listen_protocol_api_path="/api/callback",
        listen_protocol_api_port=7070,
        connect_live_stream_id=None,
        connect_live_stream_listen_delete=None,
        connect_live_stream_no_dependencies=None,
        connect_live_stream_with_inferences=None,
        connect_live_stream_start_timestamp=None,
        connect_live_stream_recover_iso_date=None,
    )


def test_listen_clears_errors_after_ping():
    helper = _listen_helper()
    with patch(f"{HELPER_MODULE}.ListenQueue", MagicMock()):
        OpenCTIConnectorHelper.listen(helper, lambda data: "")
    assert helper.connector_info.clear_errors_after_ping is True


def test_listen_stream_clears_errors_after_ping():
    helper = _listen_helper()
    with patch(f"{HELPER_MODULE}.ListenStream", MagicMock()):
        OpenCTIConnectorHelper.listen_stream(helper, lambda msg: None)
    assert helper.connector_info.clear_errors_after_ping is True


def test_flag_is_set_before_the_listener_starts():
    helper = _listen_helper()
    flag_at_start = []

    def record_flag(*args, **kwargs):
        flag_at_start.append(helper.connector_info.clear_errors_after_ping)
        return MagicMock()

    with patch(f"{HELPER_MODULE}.ListenStream", side_effect=record_flag):
        OpenCTIConnectorHelper.listen_stream(helper, lambda msg: None)
    assert flag_at_start == [True]
