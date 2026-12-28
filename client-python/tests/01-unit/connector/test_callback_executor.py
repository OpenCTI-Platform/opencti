import sys
from typing import Dict, List
from unittest.mock import MagicMock

import pytest

from pycti.connector.opencti_callback_executor import (
    CallbackExecutor,
    ErrorCollector,
    _ConnectorRunError,
)

API_ERROR = {
    "code": "API_UNREACHABLE",
    "message": "Source API returned 503",
    "criticity": 3,
}
BAD_VALUE_ERROR = {
    "code": "other.unknown",
    "message": "ValueError: bad value",
    "criticity": 50,
}


class InMemoryErrorCollector(ErrorCollector):
    def __init__(self):
        self.errors: List[Dict] = [{"code": "PREVIOUS", "message": "", "criticity": 1}]
        self.reset_count = 0

    def add_errors(self, errors: List[_ConnectorRunError]) -> None:
        self.errors.extend(error.model_dump() for error in errors)

    def reset(self) -> None:
        self.reset_count += 1
        self.errors = []


def _run(callback):
    collector = InMemoryErrorCollector()
    logger = MagicMock()
    metric = MagicMock()
    CallbackExecutor(collector, logger, metric).execute(callback)
    return collector, logger, metric


def test_collector_is_reset_before_the_callback_runs():
    collector = InMemoryErrorCollector()

    def process():
        assert collector.reset_count == 1
        return [API_ERROR]

    CallbackExecutor(collector, MagicMock(), MagicMock()).execute(process)
    assert collector.errors == [API_ERROR]


def test_collector_is_reset_on_each_run_by_default():
    collector = InMemoryErrorCollector()
    executor = CallbackExecutor(collector, MagicMock(), MagicMock())
    executor.execute(lambda: [API_ERROR])
    executor.execute(lambda: [API_ERROR])
    assert collector.reset_count == 2
    assert collector.errors == [API_ERROR]


def test_errors_accumulate_without_reset_on_each_run():
    collector = InMemoryErrorCollector()
    previous_errors = list(collector.errors)
    executor = CallbackExecutor(
        collector, MagicMock(), MagicMock(), reset_on_each_run=False
    )
    executor.execute(lambda: [API_ERROR])
    executor.execute(lambda: [API_ERROR])
    assert collector.reset_count == 0
    assert collector.errors == [*previous_errors, API_ERROR, API_ERROR]


def test_returned_errors_are_validated_before_being_collected():
    collector, logger, metric = _run(lambda: [API_ERROR, {"code": "NO_CRITICITY"}])
    assert collector.errors == [API_ERROR]
    logger.warning.assert_called_once()
    metric.inc.assert_not_called()


def test_raised_exception_is_collected_counted_and_logged():
    def process():
        raise ValueError("bad value")

    collector, logger, metric = _run(process)
    assert collector.errors == [BAD_VALUE_ERROR]
    metric.inc.assert_called_once_with("error_count")
    logger.error.assert_called_once_with(
        "Connector run raised an exception", {"reason": "ValueError: bad value"}
    )


def test_raised_exception_is_logged_while_it_is_handled():
    # AppLogger.error() logs with exc_info=1: the traceback is the exception being handled when it is called
    raised = ValueError("bad value")
    handled_when_logged = []
    logger = MagicMock()
    logger.error.side_effect = lambda *args: handled_when_logged.append(
        sys.exc_info()[1]
    )

    def process():
        raise raised

    CallbackExecutor(InMemoryErrorCollector(), logger, MagicMock()).execute(process)
    assert handled_when_logged == [raised]


def test_errors_yielded_before_an_exception_are_kept():
    def process():
        yield API_ERROR
        raise ValueError("bad value")

    collector, _, _ = _run(process)
    assert collector.errors == [API_ERROR, BAD_VALUE_ERROR]


def _raising_executor():
    collector = InMemoryErrorCollector()
    logger = MagicMock()
    metric = MagicMock()
    executor = CallbackExecutor(
        collector, logger, metric, reset_on_each_run=False, raise_exceptions=True
    )
    return executor, collector, logger, metric


def test_raise_exceptions_reports_then_raises_the_same_exception():
    raised = ValueError("bad value")

    def process():
        raise raised

    executor, collector, _, _ = _raising_executor()
    with pytest.raises(ValueError) as caught:
        executor.execute(process)
    assert caught.value is raised
    assert collector.errors[-1] == BAD_VALUE_ERROR


def test_raise_exceptions_neither_logs_nor_counts_the_exception():
    def process():
        raise ValueError("bad value")

    executor, _, logger, metric = _raising_executor()
    with pytest.raises(ValueError):
        executor.execute(process)
    logger.error.assert_not_called()
    metric.inc.assert_not_called()


def test_raise_exceptions_keeps_errors_yielded_before_the_exception():
    def process():
        yield API_ERROR
        raise ValueError("bad value")

    executor, collector, _, _ = _raising_executor()
    with pytest.raises(ValueError):
        executor.execute(process)
    assert collector.errors[-2:] == [API_ERROR, BAD_VALUE_ERROR]


def test_raise_exceptions_returns_when_nothing_is_raised():
    executor, collector, _, _ = _raising_executor()
    assert executor.execute(lambda: None).succeeded is True
    assert collector.errors == [{"code": "PREVIOUS", "message": "", "criticity": 1}]


def test_base_exceptions_propagate():
    def process():
        raise KeyboardInterrupt()

    with pytest.raises(KeyboardInterrupt):
        _run(process)


def _execute(callback) -> bool:
    return (
        CallbackExecutor(InMemoryErrorCollector(), MagicMock(), MagicMock())
        .execute(callback)
        .succeeded
    )


@pytest.mark.parametrize(
    "result",
    [None, [], True, "done", iter([])],
    ids=["none", "empty-list", "true", "status-string", "empty-generator"],
)
def test_run_without_errors_succeeds(result):
    assert _execute(lambda: result) is True


def test_run_returning_only_malformed_errors_succeeds():
    # Malformed errors are dropped with a warning: nothing is reported
    assert _execute(lambda: [{"code": "A"}, "not an error"]) is True


def test_run_returning_a_single_error_dict_succeeds():
    # Ignored with a warning, as it is not a list
    assert _execute(lambda: API_ERROR) is True


def _error(criticity: int) -> Dict:
    return {"code": f"CRITICITY_{criticity}", "message": "", "criticity": criticity}


@pytest.mark.parametrize(
    "criticities, succeeded",
    [
        ([0], True),
        ([39], True),
        ([40], False),
        ([0, 39, 3], True),
        ([0, 50, 3], False),
    ],
    ids=["zero", "below-threshold", "threshold", "all-below", "one-blocking"],
)
def test_run_returning_errors_fails_from_a_blocking_criticity(criticities, succeeded):
    assert _execute(lambda: [_error(c) for c in criticities]) is succeeded


def test_run_yielding_a_blocking_error_fails():
    def process():
        yield _error(40)

    assert _execute(process) is False


def test_run_raising_without_criticity_fails():
    def process():
        raise ValueError("bad value")

    assert _execute(process) is False


@pytest.mark.parametrize(
    "criticity, succeeded",
    [(39, True), (40, False)],
    ids=["below-threshold", "threshold"],
)
def test_run_raising_uses_the_criticity_of_the_exception(criticity, succeeded):
    exc = Exception("advisory")
    exc.criticity = criticity

    def process():
        raise exc

    assert _execute(process) is succeeded


def test_run_raising_a_blocking_exception_after_advisory_errors_fails():
    def process():
        yield _error(0)
        raise ValueError("bad value")

    assert _execute(process) is False


def _result(callback):
    return CallbackExecutor(InMemoryErrorCollector(), MagicMock(), MagicMock()).execute(
        callback
    )


@pytest.mark.parametrize(
    "value",
    [None, "Enrichment done", True, 3],
    ids=["none", "status-string", "true", "int"],
)
def test_result_holds_the_value_the_callback_returned(value):
    result = _result(lambda: value)
    assert result.value == value
    assert result.error_message is None
    assert result.raised is False
    assert result.succeeded is True


def test_result_holds_the_errors_a_generator_yielded():
    def process():
        yield API_ERROR

    assert _result(process).value == [API_ERROR]


def test_result_holds_the_message_of_the_raised_exception():
    def process():
        raise ValueError("bad value")

    result = _result(process)
    assert result.value is None
    # str() of the exception, as a listener reported it before errors were collected
    assert result.error_message == "bad value"
    assert result.raised is True
    assert result.succeeded is False


def test_result_of_an_exception_without_message_is_raised_with_an_empty_message():
    def process():
        raise ValueError()

    result = _result(process)
    assert result.error_message == ""
    assert result.raised is True


def test_result_of_an_exception_whose_str_raises_holds_its_type_name():
    class Unprintable(Exception):
        def __str__(self):
            raise RuntimeError("cannot print")

    def process():
        raise Unprintable()

    assert _result(process).error_message == "Unprintable"


def test_result_of_an_advisory_exception_is_raised_but_succeeded():
    exc = Exception("advisory")
    exc.criticity = 10

    def process():
        raise exc

    result = _result(process)
    assert result.raised is True
    assert result.succeeded is True


def _threshold_executor(threshold: int = 40):
    collector = InMemoryErrorCollector()
    logger = MagicMock()
    metric = MagicMock()
    executor = CallbackExecutor(
        collector,
        logger,
        metric,
        reset_on_each_run=False,
        raise_exceptions=True,
        re_raise_above_criticity=threshold,
    )
    return executor, collector, logger, metric


def _exception(criticity=None) -> Exception:
    exc = ValueError("bad value")
    if criticity is not None:
        exc.criticity = criticity
    return exc


def _raise(exc: BaseException):
    def process():
        raise exc

    return process


@pytest.mark.parametrize(
    "criticity", [41, None, "50"], ids=["above", "missing", "invalid"]
)
def test_re_raise_above_criticity_raises_an_exception_above_it_or_without_criticity(
    criticity,
):
    raised = _exception(criticity)
    executor, collector, logger, metric = _threshold_executor()
    with pytest.raises(ValueError) as caught:
        executor.execute(_raise(raised))
    assert caught.value is raised
    assert collector.errors[-1]["message"] == "ValueError: bad value"
    logger.error.assert_not_called()
    metric.inc.assert_not_called()


@pytest.mark.parametrize("criticity", [40, 0], ids=["equal", "below"])
def test_re_raise_above_criticity_handles_an_exception_up_to_it(criticity):
    executor, collector, logger, metric = _threshold_executor()
    result = executor.execute(_raise(_exception(criticity)))
    assert result.error_message == "bad value"
    assert result.succeeded is (criticity < 40)
    assert collector.errors[-1]["criticity"] == criticity
    logger.error.assert_called_once()
    metric.inc.assert_called_once_with("error_count")


def test_re_raise_above_criticity_requires_raise_exceptions():
    with pytest.raises(ValueError):
        CallbackExecutor(
            MagicMock(), MagicMock(), MagicMock(), re_raise_above_criticity=40
        )


@pytest.mark.parametrize("threshold", ["40", 40.0, True], ids=["str", "float", "bool"])
def test_re_raise_above_criticity_must_be_an_int(threshold):
    with pytest.raises(ValueError):
        CallbackExecutor(
            MagicMock(),
            MagicMock(),
            MagicMock(),
            raise_exceptions=True,
            re_raise_above_criticity=threshold,
        )


@pytest.mark.skipif(sys.version_info < (3, 11), reason="ExceptionGroup is Python 3.11+")
@pytest.mark.parametrize(
    "criticities, raised",
    [
        ([10, 41], True),
        ([10, None], True),
        ([10, [20, 41]], True),
        ([10, 40], False),
        ([10, [20, 30]], False),
    ],
    ids=["one-above", "one-missing", "nested-above", "all-up-to", "nested-all-below"],
)
def test_re_raise_above_criticity_raises_a_group_when_one_exception_must_be(
    criticities, raised
):
    def group(items):
        return ExceptionGroup(  # noqa: F821 pylint: disable=undefined-variable
            "run failed",
            [
                group(item) if isinstance(item, list) else _exception(item)
                for item in items
            ],
        )

    exc = group(criticities)
    executor, _, _, _ = _threshold_executor()
    if raised:
        with pytest.raises(
            ExceptionGroup
        ):  # noqa: F821 pylint: disable=undefined-variable
            executor.execute(_raise(exc))
    else:
        assert executor.execute(_raise(exc)).raised is True


def _advisory_executor():
    collector = InMemoryErrorCollector()
    logger = MagicMock()
    metric = MagicMock()
    executor = CallbackExecutor(
        collector, logger, metric, advisory_exceptions_as_warnings=True
    )
    return executor, collector, logger, metric


def test_advisory_exceptions_as_warnings_logs_an_advisory_exception_as_a_warning():
    executor, collector, logger, metric = _advisory_executor()
    result = executor.execute(_raise(_exception(30)))
    assert result.succeeded is True
    assert collector.errors[-1]["criticity"] == 30
    logger.warning.assert_called_once_with(
        "Connector run raised an exception", {"reason": "ValueError: bad value"}
    )
    logger.error.assert_not_called()
    metric.inc.assert_not_called()


@pytest.mark.skipif(sys.version_info < (3, 11), reason="ExceptionGroup is Python 3.11+")
@pytest.mark.parametrize(
    "criticities, counted",
    [([30, 20], False), ([30, 50], True)],
    ids=["warnings-only", "mixed"],
)
def test_advisory_exceptions_as_warnings_counts_a_group_with_a_blocking_exception(
    criticities, counted
):
    group = ExceptionGroup(  # noqa: F821 pylint: disable=undefined-variable
        "run failed", [_exception(criticity) for criticity in criticities]
    )
    executor, collector, logger, metric = _advisory_executor()
    result = executor.execute(_raise(group))
    assert [error["criticity"] for error in collector.errors] == criticities
    assert result.succeeded is not counted
    assert logger.error.called is counted
    assert logger.warning.called is not counted
    assert metric.inc.called is counted


def _message_executor():
    collector = InMemoryErrorCollector()
    logger = MagicMock()
    executor = CallbackExecutor(
        collector, logger, MagicMock(), return_message_on_success=True
    )
    return executor, collector, logger


@pytest.mark.parametrize(
    "value",
    ["Sending 3 bundles", [API_ERROR], {"code": "NOT_AN_ERROR"}, None],
    ids=["string", "list", "mapping", "none"],
)
def test_return_message_on_success_returns_the_value_without_reading_errors(value):
    executor, collector, logger = _message_executor()
    result = executor.execute(lambda: value)
    assert result.value == value
    assert result.succeeded is True
    assert collector.errors == []
    logger.warning.assert_not_called()


def test_return_message_on_success_does_not_consume_a_generator():
    def process():
        yield API_ERROR

    executor, collector, _ = _message_executor()
    generator = process()
    result = executor.execute(lambda: generator)
    assert result.value is generator
    assert collector.errors == []


def test_return_message_on_success_still_reports_a_raised_exception():
    def process():
        raise ValueError("bad value")

    executor, collector, _ = _message_executor()
    result = executor.execute(process)
    assert result.raised is True
    assert result.value is None
    assert result.succeeded is False
    assert collector.errors == [BAD_VALUE_ERROR]
