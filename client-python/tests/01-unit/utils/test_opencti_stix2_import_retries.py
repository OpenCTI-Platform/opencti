import random
import time
from unittest.mock import MagicMock

import pytest

from pycti import OpenCTIApiClient, OpenCTIStix2
from pycti.utils import opencti_stix2 as stix2_module
from pycti.utils.opencti_stix2 import (
    ERROR_TYPE_MISSING_REFERENCE,
    ERROR_TYPE_PIR_BATCH_RETRY,
    PROCESSING_COUNT,
    _env_bool,
    _env_float,
    missing_ref_retry_delay,
)


@pytest.fixture
def opencti_stix2():
    api_client = OpenCTIApiClient(
        "http://fake:4000", "fake", ssl_verify=False, perform_health_check=False
    )
    return OpenCTIStix2(api_client)


@pytest.fixture
def uniform_bounds(monkeypatch):
    """Replace random.uniform by its midpoint and record the (low, high) bounds it was given."""
    bounds = []

    def fake_uniform(low, high):
        bounds.append((low, high))
        return (low + high) / 2

    monkeypatch.setattr(random, "uniform", fake_uniform)
    return bounds


class _MissingRefThenSuccess:
    """import_item stand-in: raises a missing-reference error `failures` times, then succeeds."""

    def __init__(self, failures: int):
        self.failures = failures
        self.calls = 0

    def __call__(self, *args, **kwargs):
        self.calls += 1
        if self.calls <= self.failures:
            raise Exception(ERROR_TYPE_MISSING_REFERENCE)
        return None


def _run_import_with_retries(monkeypatch, opencti_stix2, failures):
    """Run import_item_with_retries against a failing import_item; capture sleeps and counters."""
    sleeps = []
    attempts = []
    error_adds = []
    monkeypatch.setattr(time, "sleep", lambda s: sleeps.append(s))
    monkeypatch.setattr(
        stix2_module.bundles_missing_reference_error_counter,
        "add",
        lambda amount, attributes=None: error_adds.append((amount, attributes)),
    )
    monkeypatch.setattr(
        stix2_module.bundles_missing_reference_retry_attempt_counter,
        "add",
        lambda amount, attributes=None: attempts.append(attributes["attempt"]),
    )
    monkeypatch.setattr(opencti_stix2, "import_item", _MissingRefThenSuccess(failures))
    # No work_id: nothing is reported to the platform on the terminal path.
    result = opencti_stix2.import_item_with_retries({"id": "x", "type": "report"})
    return result, sleeps, attempts, error_adds


# --- schedule function -------------------------------------------------------------------------


def test_default_schedule_is_legacy_flat_wait(monkeypatch, uniform_bounds):
    # Flag off by default: the historical random.uniform(1, 3) on every attempt.
    assert stix2_module.MISSING_REF_RETRY_EXPONENTIAL is False
    delays = [missing_ref_retry_delay(i) for i in range(PROCESSING_COUNT)]
    assert uniform_bounds == [(1, 3)] * PROCESSING_COUNT
    assert delays == [2.0] * PROCESSING_COUNT


def test_exponential_schedule_is_fast_first(monkeypatch, uniform_bounds):
    monkeypatch.setattr(stix2_module, "MISSING_REF_RETRY_EXPONENTIAL", True)
    monkeypatch.setattr(stix2_module, "MISSING_REF_RETRY_INITIAL_DELAY", 0.5)
    monkeypatch.setattr(stix2_module, "MISSING_REF_RETRY_FACTOR", 2.0)
    delays = [missing_ref_retry_delay(i) for i in range(PROCESSING_COUNT)]
    # +-50% jitter around 0.5s, 1s, 2s, 4s: mean total budget 7.5s.
    assert uniform_bounds == [(0.25, 0.75), (0.5, 1.5), (1.0, 3.0), (2.0, 6.0)]
    assert delays == [0.5, 1.0, 2.0, 4.0]
    assert sum(delays) == 7.5


def test_exponential_schedule_honors_knobs(monkeypatch, uniform_bounds):
    monkeypatch.setattr(stix2_module, "MISSING_REF_RETRY_EXPONENTIAL", True)
    monkeypatch.setattr(stix2_module, "MISSING_REF_RETRY_INITIAL_DELAY", 1.0)
    monkeypatch.setattr(stix2_module, "MISSING_REF_RETRY_FACTOR", 1.0)
    delays = [missing_ref_retry_delay(i) for i in range(3)]
    # factor 1 = constant delay
    assert uniform_bounds == [(0.5, 1.5)] * 3
    assert delays == [1.0] * 3


# --- retry loop ---------------------------------------------------------------------------------


def test_missing_ref_retry_loop_legacy(
    opencti_stix2: OpenCTIStix2, monkeypatch, uniform_bounds
):
    result, sleeps, attempts, error_adds = _run_import_with_retries(
        monkeypatch, opencti_stix2, failures=PROCESSING_COUNT
    )
    # Healed on the 5th call, after the 4 retries allowed by PROCESSING_COUNT.
    assert result is None
    assert sleeps == [2.0] * PROCESSING_COUNT
    # The historical counter keeps its exact shape: one label-free add per retry.
    assert error_adds == [(1, None)] * PROCESSING_COUNT
    # attempt attribute is 1-based, on the dedicated counter, whatever the schedule.
    assert attempts == [1, 2, 3, 4]


def test_missing_ref_retry_loop_exponential(
    opencti_stix2: OpenCTIStix2, monkeypatch, uniform_bounds
):
    monkeypatch.setattr(stix2_module, "MISSING_REF_RETRY_EXPONENTIAL", True)
    result, sleeps, attempts, error_adds = _run_import_with_retries(
        monkeypatch, opencti_stix2, failures=PROCESSING_COUNT
    )
    assert result is None
    assert sleeps == [0.5, 1.0, 2.0, 4.0]
    assert error_adds == [(1, None)] * PROCESSING_COUNT
    assert attempts == [1, 2, 3, 4]


def test_missing_ref_retry_loop_stops_after_processing_count(
    opencti_stix2: OpenCTIStix2, monkeypatch, uniform_bounds
):
    # One failure too many: the missing-reference branch is no longer in retry, the item goes
    # to the terminal technical-error path (no more sleep) and is not re-attempted.
    result, sleeps, attempts, error_adds = _run_import_with_retries(
        monkeypatch, opencti_stix2, failures=PROCESSING_COUNT + 1
    )
    assert result is None
    assert len(sleeps) == PROCESSING_COUNT
    assert error_adds == [(1, None)] * PROCESSING_COUNT
    assert attempts == list(range(1, PROCESSING_COUNT + 1))
    assert opencti_stix2.import_item.calls == PROCESSING_COUNT + 1


# --- pir batch retry -----------------------------------------------------------------------------


class _PirBatchRetryThenSuccess:
    """import_item stand-in: raises a PIR batch retry error `failures` times, then succeeds."""

    def __init__(self, failures: int):
        self.failures = failures
        self.calls = 0

    def __call__(self, *args, **kwargs):
        self.calls += 1
        if self.calls <= self.failures:
            raise Exception("The PIR batch could not be fully applied: PIR_BATCH_RETRY")
        return None


def test_pir_batch_retry_error_type_value():
    assert ERROR_TYPE_PIR_BATCH_RETRY == "PIR_BATCH_RETRY"


def test_pir_batch_retry_is_retried_beyond_the_missing_reference_bound(
    opencti_stix2: OpenCTIStix2, monkeypatch, uniform_bounds
):
    sleeps = []
    technical_errors = []
    monkeypatch.setattr(time, "sleep", lambda s: sleeps.append(s))
    monkeypatch.setattr(
        stix2_module.bundles_technical_error_counter,
        "add",
        lambda amount, attributes=None: technical_errors.append(amount),
    )
    # Like a lock error, not bounded by PROCESSING_COUNT.
    failures = PROCESSING_COUNT * 5
    stand_in = _PirBatchRetryThenSuccess(failures)
    monkeypatch.setattr(opencti_stix2, "import_item", stand_in)

    result = opencti_stix2.import_item_with_retries({"id": "x", "type": "report"})

    assert result is None
    assert stand_in.calls == failures + 1
    # Jittered 1-3 s sleep, like the lock error.
    assert sleeps == [2.0] * failures
    assert set(uniform_bounds) == {(1, 3)}
    # Not a technical error: the item is never rejected.
    assert technical_errors == []


def test_pir_batch_retry_retried_twice_then_succeeds(
    opencti_stix2: OpenCTIStix2, monkeypatch, uniform_bounds
):
    sleeps = []
    monkeypatch.setattr(time, "sleep", lambda s: sleeps.append(s))
    stand_in = _PirBatchRetryThenSuccess(2)
    monkeypatch.setattr(opencti_stix2, "import_item", stand_in)

    result = opencti_stix2.import_item_with_retries({"id": "x", "type": "report"})

    assert result is None
    assert stand_in.calls == 3
    assert sleeps == [2.0, 2.0]


def test_pir_batch_retry_is_counted_on_its_own_counter(
    opencti_stix2: OpenCTIStix2, monkeypatch, uniform_bounds
):
    pir_adds = []
    lock_adds = []
    monkeypatch.setattr(time, "sleep", lambda s: None)
    monkeypatch.setattr(
        stix2_module.bundles_pir_batch_retry_counter,
        "add",
        lambda amount, attributes=None: pir_adds.append(amount),
    )
    monkeypatch.setattr(
        stix2_module.bundles_lock_error_counter,
        "add",
        lambda amount, attributes=None: lock_adds.append(amount),
    )
    monkeypatch.setattr(opencti_stix2, "import_item", _PirBatchRetryThenSuccess(2))

    opencti_stix2.import_item_with_retries({"id": "x", "type": "report"})

    assert pir_adds == [1, 1]
    assert lock_adds == []


def _pir_decisions_item(source_ids):
    """A pir_apply_decisions item flagging each source for one criterion."""
    return {
        "id": "pir--1",
        "type": "pir",
        "input": [
            {"sourceId": source_id, "explanations": [], "unflagCriterionIds": ["c1"]}
            for source_id in source_ids
        ],
        "extensions": {
            "extension-definition--ea279b3e-5c71-4632-ac08-831c66a786ba": {
                "opencti_operation": "pir_apply_decisions"
            }
        },
    }


class _PirBatchRetryOnceThenSuccess:
    """pir_apply_decisions stand-in: fails once with the error the API client raises, then succeeds."""

    def __init__(self, error_data):
        self.error_data = error_data
        self.inputs = []

    def __call__(self, **kwargs):
        self.inputs.append(kwargs["input"])
        if len(self.inputs) == 1:
            # As opencti_api_client.query raises it: name and extensions data in one dict.
            raise ValueError(
                {
                    "name": ERROR_TYPE_PIR_BATCH_RETRY,
                    "error_message": "Some PIR decisions were not applied",
                    **self.error_data,
                }
            )
        return {"applied": len(kwargs["input"]), "skipped": 0}


def _run_pir_decisions_with_retry(monkeypatch, opencti_stix2, item, error_data):
    """Run import_item_with_retries on a pir_apply_decisions item failing once."""
    monkeypatch.setattr(time, "sleep", lambda s: None)
    stand_in = _PirBatchRetryOnceThenSuccess(error_data)
    opencti_stix2.opencti.pir = MagicMock()
    opencti_stix2.opencti.pir.pir_apply_decisions.side_effect = stand_in
    result = opencti_stix2.import_item_with_retries(item)
    return result, stand_in.inputs


def test_pir_batch_retry_sends_again_only_the_decisions_not_applied(
    opencti_stix2: OpenCTIStix2, monkeypatch, uniform_bounds
):
    item = _pir_decisions_item(["s1", "s2", "s3", "s4"])
    original_input = list(item["input"])

    result, inputs = _run_pir_decisions_with_retry(
        monkeypatch,
        opencti_stix2,
        item,
        {"pirId": "pir-internal-id", "sourceIds": ["s4", "s2"]},
    )

    assert result is None
    assert [decision["sourceId"] for decision in inputs[0]] == ["s1", "s2", "s3", "s4"]
    # The order of the batch is kept.
    assert [decision["sourceId"] for decision in inputs[1]] == ["s2", "s4"]
    assert inputs[1] == [original_input[1], original_input[3]]
    # The item given by the caller is not changed.
    assert item["input"] == original_input


def test_pir_batch_retry_keeps_the_other_fields_of_the_item(
    opencti_stix2: OpenCTIStix2, monkeypatch, uniform_bounds
):
    item = _pir_decisions_item(["s1", "s2"])
    narrowed = opencti_stix2._narrow_pir_decisions_to_retry(
        item, ValueError({"name": ERROR_TYPE_PIR_BATCH_RETRY, "sourceIds": ["s2"]})
    )

    assert narrowed["input"] == [item["input"][1]]
    assert {key: value for key, value in narrowed.items() if key != "input"} == {
        key: value for key, value in item.items() if key != "input"
    }


@pytest.mark.parametrize(
    "error_data",
    [
        {},  # no ids
        {"sourceIds": []},  # empty ids
        {"sourceIds": ["unknown"]},  # ids matching no decision
    ],
)
def test_pir_batch_retry_without_usable_ids_sends_again_the_whole_batch(
    opencti_stix2: OpenCTIStix2, monkeypatch, uniform_bounds, error_data
):
    item = _pir_decisions_item(["s1", "s2"])

    result, inputs = _run_pir_decisions_with_retry(
        monkeypatch, opencti_stix2, item, error_data
    )

    assert result is None
    assert inputs[1] == inputs[0] == item["input"]


def test_pir_batch_retry_does_not_narrow_another_operation(
    opencti_stix2: OpenCTIStix2,
):
    item = {
        "id": "x",
        "type": "report",
        "input": [{"sourceId": "s1"}, {"sourceId": "s2"}],
    }

    narrowed = opencti_stix2._narrow_pir_decisions_to_retry(
        item, ValueError({"name": ERROR_TYPE_PIR_BATCH_RETRY, "sourceIds": ["s2"]})
    )

    assert narrowed is item


def test_pir_apply_decisions_operation_dispatch(opencti_stix2: OpenCTIStix2):
    decisions = [
        {"sourceId": "source-1", "explanations": [], "unflagCriterionIds": ["c1"]},
    ]
    opencti_stix2.opencti.pir = MagicMock()
    item = {
        "id": "pir--1",
        "type": "pir",
        "input": decisions,
        "extensions": {
            "extension-definition--ea279b3e-5c71-4632-ac08-831c66a786ba": {
                "opencti_operation": "pir_apply_decisions"
            }
        },
    }

    opencti_stix2.import_item(item)

    opencti_stix2.opencti.pir.pir_apply_decisions.assert_called_once_with(
        id="pir--1",
        input=decisions,
    )


@pytest.mark.parametrize("operation", ["pir_flag_element", "pir_unflag_element"])
def test_obsolete_pir_operations_are_dropped(opencti_stix2: OpenCTIStix2, operation):
    opencti_stix2.opencti.pir = MagicMock()
    opencti_stix2.opencti.app_logger = MagicMock()
    item = {
        "id": "pir--1",
        "type": "pir",
        "input": {"sourceId": "source-1", "explanations": []},
        "extensions": {
            "extension-definition--ea279b3e-5c71-4632-ac08-831c66a786ba": {
                "opencti_operation": operation
            }
        },
    }

    opencti_stix2.import_item(item)

    assert opencti_stix2.opencti.pir.method_calls == []
    opencti_stix2.opencti.app_logger.warning.assert_called_once()
    assert (
        "obsolete PIR operation dropped"
        in opencti_stix2.opencti.app_logger.warning.call_args[0][0]
    )


# --- env parsing --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw,default,expected",
    [
        (None, False, False),  # unset
        ("", False, False),  # empty -> default
        ("true", False, True),
        ("True", False, True),
        ("1", False, True),
        ("yes", False, True),
        ("on", False, True),
        ("false", True, False),
        ("0", True, False),
        ("off", True, False),
        ("maybe", False, False),  # unknown -> default
        ("maybe", True, True),
    ],
)
def test_env_bool_is_tolerant(monkeypatch, raw, default, expected):
    name = "OPENCTI_TEST_ENV_BOOL"
    if raw is None:
        monkeypatch.delenv(name, raising=False)
    else:
        monkeypatch.setenv(name, raw)
    assert _env_bool(name, default=default) is expected


@pytest.mark.parametrize(
    "raw,default,minimum,expected",
    [
        (None, 0.5, 0.0, 0.5),  # unset
        ("", 0.5, 0.0, 0.5),  # empty
        ("abc", 0.5, 0.0, 0.5),  # malformed
        ("nan", 0.5, 0.0, 0.5),  # not finite
        ("inf", 0.5, 0.0, 0.5),  # not finite
        ("-1", 0.5, 0.0, 0.0),  # clamped to minimum
        ("0.25", 0.5, 0.0, 0.25),
        ("0.5", 2.0, 1.0, 1.0),  # factor clamped to >= 1
        ("3", 2.0, 1.0, 3.0),
    ],
)
def test_env_float_is_tolerant(monkeypatch, raw, default, minimum, expected):
    name = "OPENCTI_TEST_ENV_FLOAT"
    if raw is None:
        monkeypatch.delenv(name, raising=False)
    else:
        monkeypatch.setenv(name, raw)
    assert _env_float(name, default=default, minimum=minimum) == expected
