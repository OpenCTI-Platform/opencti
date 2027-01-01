"""Tests for required settings in get_config_variable (issue #13530)."""

import pytest

from pycti.connector.opencti_connector_helper import get_config_variable

ENV = "OPENCTI_TEST_REQUIRED_SETTING"
YAML_PATH = ["opencti", "test_required_setting"]


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.delenv(ENV, raising=False)


@pytest.mark.parametrize(
    "config", [{}, {"opencti": {}}, {"other": {"test_required_setting": "x"}}, None]
)
def test_required_setting_missing_everywhere_raises(config):
    with pytest.raises(ValueError, match=f"The configuration {ENV} is required"):
        get_config_variable(ENV, YAML_PATH, config, required=True)


def test_required_setting_without_yaml_path_raises():
    with pytest.raises(ValueError, match=f"The configuration {ENV} is required"):
        get_config_variable(ENV, None, {}, required=True)


def test_required_boolean_setting_missing_raises():
    with pytest.raises(ValueError, match=f"The configuration {ENV} is required"):
        get_config_variable(ENV, YAML_PATH, {}, isBoolean=True, required=True)


def test_required_setting_with_default_returns_default():
    assert get_config_variable(ENV, YAML_PATH, {}, default="d", required=True) == "d"


def test_required_setting_found_in_config_is_returned():
    config = {"opencti": {"test_required_setting": "http://localhost"}}
    assert (
        get_config_variable(ENV, YAML_PATH, config, required=True) == "http://localhost"
    )


def test_required_setting_found_in_environment_is_returned(monkeypatch):
    monkeypatch.setenv(ENV, "http://localhost")
    assert get_config_variable(ENV, YAML_PATH, {}, required=True) == "http://localhost"


def test_optional_setting_missing_returns_default():
    assert get_config_variable(ENV, YAML_PATH, {}) is None
    assert get_config_variable(ENV, YAML_PATH, {}, default="d") == "d"
