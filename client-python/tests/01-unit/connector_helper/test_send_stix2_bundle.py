"""Unit tests for bounded RabbitMQ publishing in send_stix2_bundle and _send_bundle."""

import json
from unittest.mock import MagicMock, patch

import pytest
from pika.exceptions import NackError, UnroutableError

from pycti.connector.opencti_connector_helper import (
    ConnectorInfo,
    OpenCTIConnectorHelper,
)

SAMPLE_BUNDLE = json.dumps(
    {
        "type": "bundle",
        "id": "bundle--00000000-0000-4000-8000-000000000001",
        "objects": [
            {
                "type": "identity",
                "id": "identity--00000000-0000-4000-8000-000000000001",
                "name": "Test",
            }
        ],
    }
)


def _make_helper():
    helper = OpenCTIConnectorHelper.__new__(OpenCTIConnectorHelper)
    helper.config = {"opencti": {"url": "http://localhost:8080", "token": "test"}}
    helper.connect_name = "TestConnector"
    helper.connector_id = "connector-1"
    helper.applicant_id = "applicant-1"
    helper.queue_protocol = "amqp"
    helper.connector_config = {
        "connection": {
            "host": "rabbitmq",
            "port": 5672,
            "vhost": "/",
            "user": "guest",
            "pass": "guest",
            "use_ssl": False,
        },
        "push_exchange": "amqp.connector.exchange",
        "push_routing": "push_routing",
    }
    helper.connector_info = ConnectorInfo()
    helper.connector_logger = MagicMock()
    helper.metric = MagicMock()
    helper.api = MagicMock()
    helper.work_id = None
    helper.validation_mode = None
    helper.draft_id = None
    helper.force_validation = False
    helper.bundle_send_to_queue = True
    helper.bundle_send_to_directory = False
    helper.bundle_send_to_directory_path = None
    helper.bundle_send_to_directory_retention = 0
    helper.bundle_send_to_s3 = False
    helper.enrichment_shared_organizations = None
    helper.playbook = None
    helper.connect_type = "INTERNAL_ENRICHMENT"
    helper.connect_validate_before_import = False
    return helper


def test_send_stix2_bundle_sets_blocked_connection_timeout():
    helper = _make_helper()
    fake_channel = MagicMock(is_open=True)
    fake_connection = MagicMock(is_open=True)
    fake_connection.channel.return_value = fake_channel

    with (
        patch("pycti.connector.opencti_connector_helper.pika.ConnectionParameters") as mock_params,
        patch("pycti.connector.opencti_connector_helper.pika.BlockingConnection", return_value=fake_connection),
        patch.object(helper, "_send_bundle") as mock_send,
    ):
        helper.send_stix2_bundle(SAMPLE_BUNDLE, no_split=True)

    mock_params.assert_called_once()
    assert mock_params.call_args.kwargs["blocked_connection_timeout"] == 30
    assert mock_params.call_args.kwargs["heartbeat"] == 10
    mock_send.assert_called_once()
    fake_channel.close.assert_called_once()
    fake_connection.close.assert_called_once()


def test_send_stix2_bundle_closes_connection_when_publish_fails():
    helper = _make_helper()
    fake_channel = MagicMock(is_open=True)
    fake_connection = MagicMock(is_open=True)
    fake_connection.channel.return_value = fake_channel

    with (
        patch("pycti.connector.opencti_connector_helper.pika.BlockingConnection", return_value=fake_connection),
        patch.object(helper, "_send_bundle", side_effect=NackError([])),
    ):
        with pytest.raises(NackError):
            helper.send_stix2_bundle(SAMPLE_BUNDLE, no_split=True)

    fake_channel.close.assert_called_once()
    fake_connection.close.assert_called_once()


def test_send_bundle_retries_and_succeeds_before_limit():
    helper = _make_helper()
    channel = MagicMock()
    channel.basic_publish.side_effect = [NackError([]), NackError([]), None]

    with patch("pycti.connector.opencti_connector_helper.time.sleep") as mock_sleep:
        helper._send_bundle(channel, SAMPLE_BUNDLE, max_retries=3)

    assert channel.basic_publish.call_count == 3
    assert mock_sleep.call_count == 2
    assert helper.connector_logger.warning.call_count == 2
    assert helper.metric.inc.call_args_list.count((("error_count",),)) == 2
    helper.metric.inc.assert_called_with("bundle_send")
    assert helper.connector_info.buffering is False


def test_send_bundle_raises_after_max_retries_on_nack():
    helper = _make_helper()
    channel = MagicMock()
    channel.basic_publish.side_effect = NackError([])

    with patch("pycti.connector.opencti_connector_helper.time.sleep") as mock_sleep:
        with pytest.raises(NackError):
            helper._send_bundle(channel, SAMPLE_BUNDLE, max_retries=2)

    assert channel.basic_publish.call_count == 3
    assert mock_sleep.call_count == 2
    assert helper.connector_logger.warning.call_count == 2
    helper.connector_logger.error.assert_called_once()
    assert helper.metric.inc.call_count == 3
    assert helper.connector_info.buffering is False


def test_send_bundle_raises_after_max_retries_on_unroutable():
    helper = _make_helper()
    channel = MagicMock()
    channel.basic_publish.side_effect = UnroutableError([])

    with patch("pycti.connector.opencti_connector_helper.time.sleep") as mock_sleep:
        with pytest.raises(UnroutableError):
            helper._send_bundle(channel, SAMPLE_BUNDLE, max_retries=1)

    assert channel.basic_publish.call_count == 2
    assert mock_sleep.call_count == 1
    assert helper.connector_logger.warning.call_count == 1
    helper.connector_logger.error.assert_called_once()
    assert helper.connector_info.buffering is False


def test_send_bundle_zero_max_retries_raises_without_sleeping():
    helper = _make_helper()
    channel = MagicMock()
    channel.basic_publish.side_effect = NackError([])

    with patch("pycti.connector.opencti_connector_helper.time.sleep") as mock_sleep:
        with pytest.raises(NackError):
            helper._send_bundle(channel, SAMPLE_BUNDLE, max_retries=0)

    assert channel.basic_publish.call_count == 1
    mock_sleep.assert_not_called()
    helper.connector_logger.warning.assert_not_called()
    helper.connector_logger.error.assert_called_once()
