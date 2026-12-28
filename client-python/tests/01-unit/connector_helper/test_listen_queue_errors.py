"""An exception raised by the callback of an internal-enrichment connector is
reported to the platform with the next ping. The work is still closed in error
with the exception's message and the next message is still processed."""

import json
from unittest.mock import MagicMock

from pycti.connector.opencti_connector_helper import ConnectorInfo, ListenQueue

ENTITY = {"id": "indicator--1", "type": "indicator"}


class SdkError(Exception):
    """Like a ConnectorError of the connectors SDK: carries a code and a criticity."""

    code = "provider.api.authentication"
    criticity = 40


def _listen_queue(callback, entity=ENTITY):
    helper = MagicMock()
    helper.connector_info = ConnectorInfo()
    helper.connector_info.clear_errors_after_ping = True
    helper.connect_type = "INTERNAL_ENRICHMENT"
    helper.api.stix2.get_reader.return_value = lambda **kwargs: entity
    listen_queue = ListenQueue.__new__(ListenQueue)
    listen_queue.helper = helper
    listen_queue.callback = callback
    listen_queue.connector_applicant_id = "connector-applicant"
    return listen_queue, helper


def _handle(listen_queue):
    listen_queue._data_handler(
        {
            "event": {
                "entity_id": ENTITY["id"],
                "entity_type": "Indicator",
                "stix_entity": json.dumps(ENTITY),
                "stix_objects": json.dumps([ENTITY]),
            },
            "internal": {"work_id": "work-1", "draft_id": "", "applicant_id": None},
        }
    )


def _raise(exc):
    def callback(data):
        raise exc

    return callback


def test_returned_message_closes_the_work():
    listen_queue, helper = _listen_queue(lambda data: "Indicator enriched")
    _handle(listen_queue)

    helper.api.work.to_processed.assert_called_once_with("work-1", "Indicator enriched")
    assert "errors" not in helper.connector_info.all_details
    helper.metric.inc.assert_not_called()


def test_raised_exception_closes_the_work_in_error_with_its_message():
    listen_queue, helper = _listen_queue(_raise(ValueError("bad value")))
    _handle(listen_queue)

    helper.api.work.to_processed.assert_called_once_with("work-1", "bad value", True)


def test_raised_exception_is_reported_with_the_ping():
    listen_queue, helper = _listen_queue(_raise(ValueError("bad value")))
    _handle(listen_queue)

    assert helper.connector_info.all_details["errors"] == [
        {"code": "other.unknown", "message": "ValueError: bad value", "criticity": 50}
    ]


def test_exception_code_and_criticity_are_reported():
    listen_queue, helper = _listen_queue(_raise(SdkError("credentials rejected")))
    _handle(listen_queue)

    assert helper.connector_info.all_details["errors"] == [
        {
            "code": "provider.api.authentication",
            "message": "SdkError: credentials rejected",
            "criticity": 40,
        }
    ]


def test_raised_exception_is_logged_and_counted_once():
    listen_queue, helper = _listen_queue(_raise(ValueError("bad value")))
    _handle(listen_queue)

    assert [call.args[0] for call in helper.connector_logger.error.call_args_list] == [
        "Connector run raised an exception"
    ]
    helper.metric.inc.assert_called_once_with("error_count")


def test_errors_added_before_the_exception_are_kept():
    listen_queue, helper = _listen_queue(None)

    def callback(data):
        helper.connector_info.add_error("item.refused", "Item refused", 10)
        raise ValueError("bad value")

    listen_queue.callback = callback
    _handle(listen_queue)

    assert [error["code"] for error in helper.connector_info.all_details["errors"]] == [
        "other.unknown",
        "item.refused",
    ]


def test_errors_of_successive_messages_accumulate_until_the_ping():
    listen_queue, helper = _listen_queue(_raise(ValueError("bad value")))
    _handle(listen_queue)
    listen_queue.callback = _raise(SdkError("credentials rejected"))
    _handle(listen_queue)

    assert sorted(
        error["code"] for error in helper.connector_info.all_details["errors"]
    ) == ["other.unknown", "provider.api.authentication"]


def test_failure_before_the_callback_is_not_reported():
    callback = MagicMock()
    listen_queue, helper = _listen_queue(callback, entity=None)
    _handle(listen_queue)

    callback.assert_not_called()
    assert "errors" not in helper.connector_info.all_details
    work_id, message, in_error = helper.api.work.to_processed.call_args.args
    assert (work_id, in_error) == ("work-1", True)
    assert message.startswith("Entity indicator--1 not found")
    helper.metric.inc.assert_called_once_with("error_count")


def test_failing_to_close_the_work_in_error_is_logged():
    listen_queue, helper = _listen_queue(_raise(ValueError("bad value")))
    helper.api.work.to_processed.side_effect = ConnectionError("platform down")
    _handle(listen_queue)

    assert [call.args[0] for call in helper.connector_logger.error.call_args_list] == [
        "Connector run raised an exception",
        "Failing reporting the processing",
    ]
    assert helper.connector_info.all_details["errors"][0]["code"] == "other.unknown"
