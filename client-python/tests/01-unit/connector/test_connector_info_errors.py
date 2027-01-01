import logging
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from pycti.connector.opencti_callback_executor import (
    CONNECTOR_ERROR_CODE_MAX_LENGTH,
    CONNECTOR_ERROR_MESSAGE_MAX_LENGTH,
)
from pycti.connector.opencti_connector_helper import (
    CONNECTOR_ERRORS_MAX_COUNT,
    ConnectorInfo,
    OpenCTIConnectorHelper,
    PingAlive,
)

API_ERROR = {
    "code": "API_UNREACHABLE",
    "message": "Source API returned 503",
    "criticity": 2,
}
RATE_ERROR = {
    "code": "RATE_LIMITED",
    "message": "Too many requests",
    "criticity": 0,
}


def test_errors_default_to_empty_list_and_are_not_sent():
    info = ConnectorInfo()
    assert info.errors == []
    assert "errors" not in info.all_details


def test_errors_from_constructor_are_copied():
    source = [API_ERROR]
    info = ConnectorInfo(errors=source)
    source.append(RATE_ERROR)
    assert info.errors == [API_ERROR]


@pytest.mark.parametrize(
    "code, message, criticity",
    [
        (404, "m", 1),
        ("   ", "m", 1),
        ("A", None, 1),
        ("A", "m", "2"),
        ("A", "m", True),
        ("A", "m", 2**31),
    ],
    ids=[
        "int-code",
        "blank-code",
        "none-message",
        "str-criticity",
        "bool-criticity",
        "out-of-int",
    ],
)
def test_add_error_ignores_an_invalid_error_with_a_warning(code, message, criticity):
    logger = MagicMock()
    info = ConnectorInfo(logger=logger)
    info.add_error(code, message, criticity)
    assert info.errors == []
    assert "errors" not in info.all_details
    logger.warning.assert_called_once()
    assert logger.warning.call_args.args[0] == "Malformed error ignored by add_error"


def test_add_error_without_logger_ignores_an_invalid_error_silently():
    info = ConnectorInfo()
    info.add_error("A", "m", "2")
    assert info.errors == []


def test_sent_errors_trim_and_truncate_strings():
    info = ConnectorInfo()
    info.add_error("  " + "C" * 300 + "  ", "  " + "M" * 2000 + "  ", 0)
    [sent_error] = info.all_details["errors"]
    assert sent_error["code"] == "C" * CONNECTOR_ERROR_CODE_MAX_LENGTH
    assert sent_error["message"] == "M" * CONNECTOR_ERROR_MESSAGE_MAX_LENGTH


def test_sent_errors_drop_invalid_entries():
    info = ConnectorInfo(
        errors=[
            API_ERROR,
            {"code": None, "message": "no code", "criticity": 0},
            {"code": "   ", "message": "blank code", "criticity": 0},
            {"code": 404, "message": "integer code", "criticity": 0},
            {"code": "NO_MESSAGE", "message": None, "criticity": 0},
            {"code": "EXTRA", "message": "extra key", "criticity": 0, "other": 1},
            {"code": "STRING", "message": "string criticity", "criticity": "HIGH"},
            {"code": "DECIMAL", "message": "decimal criticity", "criticity": 1.5},
            {"code": "BOOLEAN", "message": "boolean criticity", "criticity": True},
            {"code": "OVERFLOW", "message": "too big criticity", "criticity": 2**31},
            {"code": "NO_CRITICITY", "message": "missing criticity"},
            "not a dict",
            None,
        ]
    )
    assert info.all_details["errors"] == [API_ERROR]


def test_sent_errors_warn_once_per_dropped_entry():
    logger = MagicMock()
    malformed_error = {"code": 404, "message": "integer code", "criticity": 0}
    info = ConnectorInfo(errors=[API_ERROR, malformed_error, None], logger=logger)
    assert info.all_details["errors"] == [API_ERROR]
    assert [call.args[0] for call in logger.warning.call_args_list] == [
        "Malformed error ignored on ping",
        "Malformed error ignored on ping",
    ]
    assert logger.warning.call_args_list[0].args[1]["received"] == repr(malformed_error)


def test_sent_valid_errors_do_not_warn():
    logger = MagicMock()
    info = ConnectorInfo(errors=[API_ERROR, RATE_ERROR], logger=logger)
    info.all_details
    logger.warning.assert_not_called()


def test_sent_errors_without_logger_drop_malformed_entries_silently():
    info = ConnectorInfo(errors=[API_ERROR, "not a dict"])
    assert info.all_details["errors"] == [API_ERROR]


def test_sent_errors_are_sorted_from_most_to_least_critical():
    info = ConnectorInfo()
    for criticity in [1, 3, 0, 2]:
        info.add_error(f"CRITICITY_{criticity}", "", criticity)
    assert [error["criticity"] for error in info.all_details["errors"]] == [3, 2, 1, 0]


def test_sent_errors_keep_most_critical_up_to_the_limit():
    info = ConnectorInfo()
    for index in range(CONNECTOR_ERRORS_MAX_COUNT):
        info.add_error(f"LOW_{index}", "", 0)
    info.add_error("CRITICAL", "", 3)
    sent_errors = info.all_details["errors"]
    assert len(sent_errors) == CONNECTOR_ERRORS_MAX_COUNT
    assert sent_errors[0]["code"] == "CRITICAL"
    assert sent_errors[-1]["code"] == f"LOW_{CONNECTOR_ERRORS_MAX_COUNT - 2}"


def test_non_iterable_errors_are_sent_as_an_empty_list():
    info = ConnectorInfo()
    info.errors = [API_ERROR]
    info._errors = 42
    assert info.all_details["errors"] == []


def test_errors_setter_replaces_and_accepts_none():
    info = ConnectorInfo(errors=[API_ERROR])
    info.errors = [RATE_ERROR]
    assert info.errors == [RATE_ERROR]
    info.errors = None
    assert info.errors == []


def test_clear_errors():
    info = ConnectorInfo(errors=[API_ERROR, RATE_ERROR])
    info.clear_errors()
    assert info.errors == []
    assert info.all_details["errors"] == []


def test_all_details_errors_is_a_snapshot():
    info = ConnectorInfo(errors=[API_ERROR])
    details = info.all_details
    info.add_error("RATE_LIMITED", "Too many requests", 0)
    assert details["errors"] == [API_ERROR]


def test_ping_alive_sends_errors_to_platform():
    connector_info = ConnectorInfo()
    connector_info.add_error("API_UNREACHABLE", "Source API returned 503", 2)
    fake_api = MagicMock()

    def fake_ping(connector_id, state, info):
        ping_alive.exit_event.set()
        return {"connector_state": None}

    fake_api.connector.ping.side_effect = fake_ping
    ping_alive = PingAlive(
        connector_logger=logging.getLogger("test-ping-alive-errors"),
        connector_id="test-connector-id",
        api=fake_api,
        get_state=lambda: None,
        set_state=lambda state: None,
        metric=MagicMock(),
        connector_info=connector_info,
    )
    ping_alive.ping()

    sent_connector_info = fake_api.connector.ping.call_args.args[2]
    assert sent_connector_info["errors"] == [API_ERROR]


def test_ping_alive_does_not_log_errors_on_each_ping():
    connector_info = ConnectorInfo()
    connector_info.add_error("API_UNREACHABLE", "Source API returned 503", 2)
    connector_logger = MagicMock()
    fake_api = MagicMock()

    def fake_ping(connector_id, state, info):
        ping_alive.exit_event.set()
        return {"connector_state": None}

    fake_api.connector.ping.side_effect = fake_ping
    ping_alive = PingAlive(
        connector_logger=connector_logger,
        connector_id="test-connector-id",
        api=fake_api,
        get_state=lambda: None,
        set_state=lambda state: None,
        metric=MagicMock(),
        connector_info=connector_info,
    )
    ping_alive.ping()

    connector_logger.info.assert_not_called()
    connector_logger.error.assert_not_called()


def _ping_alive(connector_info, ping_results):
    """A PingAlive whose fake API answers each ping with the next item of
    ping_results (an exception is raised), and stops after the last one."""
    fake_api = MagicMock()
    remaining = list(ping_results)

    def fake_ping(connector_id, state, info):
        result = remaining.pop(0)
        if not remaining:
            ping_alive.exit_event.set()
        if isinstance(result, Exception):
            raise result
        return result

    fake_api.connector.ping.side_effect = fake_ping
    ping_alive = PingAlive(
        connector_logger=MagicMock(),
        connector_id="test-connector-id",
        api=fake_api,
        get_state=lambda: None,
        set_state=lambda state: None,
        metric=MagicMock(),
        connector_info=connector_info,
    )
    # The real loop waits 40s between pings
    ping_alive.exit_event.wait = lambda timeout: None
    return ping_alive, fake_api


def _sent_infos(fake_api):
    return [call.args[2] for call in fake_api.connector.ping.call_args_list]


PING_OK = {"connector_state": None}


def test_clear_errors_after_ping_is_off_by_default():
    assert ConnectorInfo().clear_errors_after_ping is False


def test_ping_keeps_errors_without_clear_errors_after_ping():
    connector_info = ConnectorInfo()
    connector_info.add_error("API_UNREACHABLE", "Source API returned 503", 2)
    ping_alive, fake_api = _ping_alive(connector_info, [PING_OK, PING_OK])
    ping_alive.ping()

    assert [info["errors"] for info in _sent_infos(fake_api)] == [
        [API_ERROR],
        [API_ERROR],
    ]
    assert connector_info.errors == [API_ERROR]


def test_ping_clears_sent_errors_with_clear_errors_after_ping():
    connector_info = ConnectorInfo()
    connector_info.clear_errors_after_ping = True
    connector_info.add_error("API_UNREACHABLE", "Source API returned 503", 2)
    ping_alive, fake_api = _ping_alive(connector_info, [PING_OK, PING_OK])
    ping_alive.ping()

    first_info, second_info = _sent_infos(fake_api)
    assert first_info["errors"] == [API_ERROR]
    # Nothing new: no list, the platform keeps the errors it stored
    assert "errors" not in second_info
    assert connector_info.errors == []


def test_clear_sent_errors_keeps_errors_added_after_the_snapshot():
    connector_info = ConnectorInfo()
    connector_info.add_error("API_UNREACHABLE", "Source API returned 503", 2)
    sent_errors = connector_info.errors_snapshot()
    connector_info.add_error("RATE_LIMITED", "Too many requests", 0)
    assert connector_info.all_details["errors"] == [API_ERROR, RATE_ERROR]

    connector_info.clear_sent_errors(sent_errors)

    assert connector_info.errors == [RATE_ERROR]
    assert connector_info.all_details["errors"] == [RATE_ERROR]


def test_clear_sent_errors_clears_only_the_sent_entry_of_a_repeated_error():
    connector_info = ConnectorInfo()
    connector_info.add_error("API_UNREACHABLE", "Source API returned 503", 2)
    sent_errors = connector_info.errors_snapshot()
    connector_info.add_error("API_UNREACHABLE", "Source API returned 503", 2)

    connector_info.clear_sent_errors(sent_errors)

    assert connector_info.errors == [API_ERROR]


def test_failed_ping_keeps_errors_for_the_next_ping():
    connector_info = ConnectorInfo()
    connector_info.clear_errors_after_ping = True
    connector_info.add_error("API_UNREACHABLE", "Source API returned 503", 2)
    ping_alive, fake_api = _ping_alive(
        connector_info, [ConnectionError("platform down"), PING_OK]
    )
    ping_alive.ping()

    assert [info["errors"] for info in _sent_infos(fake_api)] == [
        [API_ERROR],
        [API_ERROR],
    ]
    assert connector_info.errors == []


def test_errors_reported_after_a_clear_are_sent_again():
    connector_info = ConnectorInfo()
    connector_info.add_error("API_UNREACHABLE", "Source API returned 503", 2)
    connector_info.clear_sent_errors(connector_info.errors_snapshot())
    assert "errors" not in connector_info.all_details

    connector_info.add_error("RATE_LIMITED", "Too many requests", 0)

    assert connector_info.all_details["errors"] == [RATE_ERROR]


def test_errors_snapshot_of_non_iterable_errors_is_empty():
    info = ConnectorInfo()
    info._errors = 42
    assert info.errors_snapshot() == []


def _force_ping_helper(connector_info, ping_results):
    """The attributes force_ping reads on OpenCTIConnectorHelper."""
    fake_api = MagicMock()
    fake_api.connector.ping.side_effect = ping_results
    return (
        SimpleNamespace(
            get_state=lambda: None,
            connector_info=connector_info,
            connector_logger=MagicMock(),
            api=fake_api,
            connector_id="test-connector-id",
            metric=MagicMock(),
        ),
        fake_api,
    )


def test_force_ping_clears_sent_errors_with_clear_errors_after_ping():
    connector_info = ConnectorInfo()
    connector_info.clear_errors_after_ping = True
    connector_info.add_error("API_UNREACHABLE", "Source API returned 503", 2)
    helper, fake_api = _force_ping_helper(connector_info, [PING_OK])

    OpenCTIConnectorHelper.force_ping(helper)

    assert _sent_infos(fake_api)[0]["errors"] == [API_ERROR]
    assert connector_info.errors == []


def test_force_ping_keeps_errors_without_clear_errors_after_ping():
    connector_info = ConnectorInfo()
    connector_info.add_error("API_UNREACHABLE", "Source API returned 503", 2)
    helper, _ = _force_ping_helper(connector_info, [PING_OK])

    OpenCTIConnectorHelper.force_ping(helper)

    assert connector_info.errors == [API_ERROR]


def test_failed_force_ping_keeps_errors():
    connector_info = ConnectorInfo()
    connector_info.clear_errors_after_ping = True
    connector_info.add_error("API_UNREACHABLE", "Source API returned 503", 2)
    helper, _ = _force_ping_helper(connector_info, ConnectionError("platform down"))

    OpenCTIConnectorHelper.force_ping(helper)

    assert connector_info.errors == [API_ERROR]


def test_sent_errors_keep_the_last_report_of_a_repeated_code():
    info = ConnectorInfo()
    info.add_error("API_UNREACHABLE", "old", 1)
    info.add_error("RATE_LIMITED", "", 2)
    info.add_error("  API_UNREACHABLE  ", "latest", 3)
    assert info.all_details["errors"] == [
        {"code": "API_UNREACHABLE", "message": "latest", "criticity": 3},
        {"code": "RATE_LIMITED", "message": "", "criticity": 2},
    ]


def test_sent_errors_count_a_repeated_code_once_against_the_limit():
    info = ConnectorInfo()
    for _ in range(CONNECTOR_ERRORS_MAX_COUNT):
        info.add_error("REPEATED", "", 3)
    info.add_error("DISTINCT", "", 2)
    assert [error["code"] for error in info.all_details["errors"]] == [
        "REPEATED",
        "DISTINCT",
    ]


def test_sent_errors_keep_the_most_critical_report_of_a_repeated_code():
    info = ConnectorInfo()
    info.add_error("api.timeout", "fatal timeout", 50)
    info.add_error("api.timeout", "retried timeout", 30)
    assert info.all_details["errors"] == [
        {"code": "api.timeout", "message": "fatal timeout", "criticity": 50},
    ]


def test_sent_errors_keep_the_last_report_of_a_repeated_code_on_tie():
    info = ConnectorInfo()
    info.add_error("api.timeout", "first", 40)
    info.add_error("api.timeout", "second", 40)
    assert info.all_details["errors"] == [
        {"code": "api.timeout", "message": "second", "criticity": 40},
    ]
