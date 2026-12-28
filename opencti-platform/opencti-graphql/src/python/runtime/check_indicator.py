import sys

import eql
import yara
from parsuricata import parse_rules
from sigma.collection import SigmaCollection
from snort.snort_parser import Parser
from stix2patterns.validator import run_validator
from utils.runtime_utils import return_data

# Longest reason returned to the caller, so a validator that echoes the whole
# pattern back cannot blow up the API error.
MAX_REASON_LENGTH = 1000


def format_reason(error):
    message = str(error).strip()
    reason = f"{type(error).__name__}: {message}" if message else type(error).__name__
    if len(reason) > MAX_REASON_LENGTH:
        return reason[: MAX_REASON_LENGTH - 3] + "..."
    return reason


def valid():
    return {"status": "success", "data": True}


def invalid(reason):
    return {"status": "success", "data": False, "reason": reason}


def check_stix(indicator_value):
    errors = run_validator(indicator_value)
    if len(errors) == 0:
        return valid()
    return invalid(format_reason(ValueError("; ".join(str(e) for e in errors))))


def check_yara(indicator_value):
    yara.compile(source=indicator_value)
    return valid()


def check_sigma(indicator_value):
    # pySigma raises on the first error (collect_errors is off), with a message
    # naming the field: invalid id, date, status, level, tag, modifier, YAML...
    SigmaCollection.from_yaml(indicator_value)
    return valid()


def check_snort(indicator_value):
    Parser(indicator_value)
    return valid()


def check_suricata(indicator_value):
    parse_rules(indicator_value)
    return valid()


def check_eql(indicator_value):
    with eql.parser.elasticsearch_syntax, eql.parser.ignore_missing_functions:
        eql.parse_query(indicator_value)
    return valid()


CHECKERS = {
    "stix": check_stix,
    "yara": check_yara,
    "sigma": check_sigma,
    "snort": check_snort,
    "suricata": check_suricata,
    "eql": check_eql,
}


def check_indicator(pattern_type, indicator_value):
    checker = CHECKERS.get(pattern_type)
    if checker is None:
        return {"status": "unknown", "data": None}
    try:
        return checker(indicator_value)
    except Exception as error:  # pylint: disable=broad-exception-caught
        return invalid(format_reason(error))


if __name__ == "__main__":
    if len(sys.argv) <= 2:
        return_data(
            {"status": "error", "message": "Missing argument to the Python script"}
        )

    if sys.argv[1] == "check":
        return_data({"status": "success"})

    data = check_indicator(sys.argv[1], sys.argv[2])
    return_data(data)
