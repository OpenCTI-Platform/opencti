"""An exception raised by the callback of a stream connector is reported to
the platform, as the errors of a scheduled run are.

Above the ERROR level (40), or without criticity, it is sent by a ping before
the stream stops, and the event is not acknowledged. At or below it, it is
logged and counted, the event is acknowledged and the stream goes on."""

import builtins
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from pycti.connector.opencti_connector_helper import ConnectorInfo, ListenStream

HELPER_MODULE = "pycti.connector.opencti_connector_helper"
START_STATE = {"start_from": "0-0", "recover_until": False}
EVENT = SimpleNamespace(id="1-0", event="create", data="{}")


class SdkError(Exception):
    """Like a ConnectorError of the connectors SDK: carries a code and a criticity."""

    code = "provider.api.authentication"
    criticity = 50


class SdkWarning(Exception):
    """A ConnectorError of the connectors SDK at the ERROR level: the stream goes on."""

    code = "provider.api.rate_limited"
    criticity = 40


def _helper():
    helper = MagicMock()
    helper.connector_info = ConnectorInfo()
    helper.connector_info.clear_errors_after_ping = True
    state = {"value": dict(START_STATE)}
    helper.get_state.side_effect = lambda: state["value"]
    helper.set_state.side_effect = lambda value: state.update(value=value)
    helper.state = state
    # What force_ping would send, read when it is called
    helper.force_ping.side_effect = lambda: helper.pinged.append(
        helper.connector_info.all_details
    )
    helper.pinged = []
    return helper


def _run_stream(helper, callback, events=(EVENT,)):
    stream = ListenStream(
        helper,
        callback,
        "http://localhost:4000/stream",
        "token",
        False,
        None,
        None,
        False,
        False,
        None,
        False,
    )
    with patch(f"{HELPER_MODULE}.SSEClient", return_value=list(events)), patch(
        f"{HELPER_MODULE}.StreamAlive"
    ), patch("sys.excepthook") as excepthook:
        stream.run()
    return excepthook


def _raise(exc):
    def callback(msg):
        raise exc

    return callback


def test_raised_exception_is_sent_by_a_ping_before_the_stream_stops():
    helper = _helper()
    excepthook = _run_stream(helper, _raise(ValueError("bad value")))

    assert [ping["errors"] for ping in helper.pinged] == [
        [
            {
                "code": "other.unknown",
                "message": "ValueError: bad value",
                "criticity": 50,
            }
        ]
    ]
    excepthook.assert_called_once()
    assert excepthook.call_args.args[0] is ValueError


def test_failed_event_is_not_acknowledged():
    helper = _helper()
    _run_stream(helper, _raise(ValueError("bad value")))
    assert helper.state["value"] == START_STATE


def test_raised_exception_is_logged_once_and_not_counted():
    helper = _helper()
    _run_stream(helper, _raise(ValueError("bad value")))

    assert [call.args[0] for call in helper.connector_logger.error.call_args_list] == [
        "Error in ListenStream loop, exit."
    ]
    helper.metric.inc.assert_not_called()


def test_exception_code_and_criticity_are_reported():
    helper = _helper()
    _run_stream(helper, _raise(SdkError("credentials rejected")))

    assert helper.pinged[0]["errors"] == [
        {
            "code": "provider.api.authentication",
            "message": "SdkError: credentials rejected",
            "criticity": 50,
        }
    ]


def test_errors_added_before_the_exception_are_kept():
    helper = _helper()

    def callback(msg):
        helper.connector_info.add_error("item.refused", "Item refused", 10)
        raise ValueError("bad value")

    _run_stream(helper, callback)

    assert [error["code"] for error in helper.pinged[0]["errors"]] == [
        "other.unknown",
        "item.refused",
    ]


@pytest.mark.skipif(
    not hasattr(builtins, "ExceptionGroup"), reason="ExceptionGroup is Python 3.11+"
)
def test_exception_group_reports_one_error_per_exception():
    helper = _helper()
    group = builtins.ExceptionGroup(
        "two failures", [ValueError("bad value"), SdkError("credentials rejected")]
    )
    _run_stream(helper, _raise(group))

    assert sorted(error["code"] for error in helper.pinged[0]["errors"]) == [
        "other.unknown",
        "provider.api.authentication",
    ]


def test_successful_event_reports_nothing_and_is_acknowledged():
    helper = _helper()
    excepthook = _run_stream(helper, lambda msg: None)

    assert "errors" not in helper.connector_info.all_details
    helper.force_ping.assert_not_called()
    excepthook.assert_not_called()
    assert helper.state["value"]["start_from"] == "1-0"


def test_failure_outside_the_callback_is_not_reported():
    helper = _helper()
    helper.get_state.side_effect = ConnectionError("platform down")
    excepthook = _run_stream(helper, lambda msg: None)

    assert "errors" not in helper.connector_info.all_details
    helper.force_ping.assert_not_called()
    excepthook.assert_called_once()


def test_exception_up_to_the_error_level_does_not_stop_the_stream():
    helper = _helper()
    processed = []
    events = (EVENT, SimpleNamespace(id="2-0", event="create", data="{}"))

    def callback(msg):
        processed.append(msg.id)
        if msg.id == "1-0":
            raise SdkWarning("slow down")

    excepthook = _run_stream(helper, callback, events)

    assert processed == ["1-0", "2-0"]
    excepthook.assert_not_called()
    helper.force_ping.assert_not_called()
    assert helper.state["value"]["start_from"] == "2-0"


def test_exception_up_to_the_error_level_is_kept_for_the_next_ping():
    helper = _helper()
    _run_stream(helper, _raise(SdkWarning("slow down")))

    assert helper.connector_info.all_details["errors"] == [
        {
            "code": "provider.api.rate_limited",
            "message": "SdkWarning: slow down",
            "criticity": 40,
        }
    ]


def test_exception_up_to_the_error_level_is_logged_and_counted():
    helper = _helper()
    _run_stream(helper, _raise(SdkWarning("slow down")))

    assert [call.args[0] for call in helper.connector_logger.error.call_args_list] == [
        "Connector run raised an exception"
    ]
    helper.metric.inc.assert_called_once_with("error_count")


@pytest.mark.skipif(
    not hasattr(builtins, "ExceptionGroup"), reason="ExceptionGroup is Python 3.11+"
)
def test_exception_group_up_to_the_error_level_does_not_stop_the_stream():
    helper = _helper()
    group = builtins.ExceptionGroup(
        "two warnings", [SdkWarning("slow down"), SdkWarning("slow down again")]
    )
    excepthook = _run_stream(helper, _raise(group))

    excepthook.assert_not_called()
    assert helper.state["value"]["start_from"] == "1-0"
