# coding: utf-8
"""A has-covered relationship must keep its scores on import (#20724)."""

from unittest.mock import MagicMock, patch

import pytest

from pycti import OpenCTIApiClient
from pycti.entities.opencti_stix_core_relationship import StixCoreRelationship

HAS_COVERED = {
    "type": "relationship",
    "id": "relationship--5a2da23f-201e-5d8a-8b1f-2a38ca99aa5c",
    "relationship_type": "has-covered",
    "source_ref": "security-coverage-result--1b2c3d4e-5f60-5a7b-8c9d-0e1f2a3b4c5d",
    "target_ref": "attack-pattern--a01b2c3d-4e5f-5a6b-8c7d-9e0f1a2b3c4d",
}


@pytest.fixture
def api_client():
    """A real OpenCTIApiClient instance, without hitting the network."""
    with patch.object(OpenCTIApiClient, "_setup_proxy_certificates"):
        client = OpenCTIApiClient(
            url="http://localhost:4000",
            token="test-token",
            ssl_verify=False,
            perform_health_check=False,
        )
        client.app_logger = MagicMock()
        return client


def import_and_get_sent_input(api_client, stix_relation):
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "data": {"stixCoreRelationshipAdd": {"id": "relationship--fake"}}
    }
    with patch.object(
        api_client.session, "post", return_value=mock_response
    ) as mocked_post:
        StixCoreRelationship(api_client).import_from_stix2(stixRelation=stix_relation)
    return mocked_post.call_args.kwargs["json"]["variables"]["input"]


def test_import_has_covered_reads_x_opencti_coverage(api_client):
    # The platform exports the scores of a has-covered as x_opencti_coverage
    stix_relation = {
        **HAS_COVERED,
        "x_opencti_coverage": [
            {"name": "Detection", "score": 50},
            {"name": "Prevention", "score": 30},
        ],
    }

    sent_input = import_and_get_sent_input(api_client, stix_relation)

    assert sent_input["coverage_information"] == [
        {"coverage_name": "Detection", "coverage_score": 50},
        {"coverage_name": "Prevention", "coverage_score": 30},
    ]


def test_import_has_covered_falls_back_on_coverage(api_client):
    # Older bundles carry the scores in coverage
    stix_relation = {**HAS_COVERED, "coverage": [{"name": "Detection", "score": 50}]}

    sent_input = import_and_get_sent_input(api_client, stix_relation)

    assert sent_input["coverage_information"] == [
        {"coverage_name": "Detection", "coverage_score": 50}
    ]


def test_import_has_covered_prefers_x_opencti_coverage_over_coverage(api_client):
    stix_relation = {
        **HAS_COVERED,
        "x_opencti_coverage": [{"name": "Detection", "score": 50}],
        "coverage": [{"name": "Detection", "score": 10}],
    }

    sent_input = import_and_get_sent_input(api_client, stix_relation)

    assert sent_input["coverage_information"] == [
        {"coverage_name": "Detection", "coverage_score": 50}
    ]


def test_import_relationship_without_scores(api_client):
    sent_input = import_and_get_sent_input(api_client, HAS_COVERED)

    assert sent_input["coverage_information"] == []


def test_import_has_covered_reads_x_opencti_coverage_last_result(api_client):
    # The platform exports the last result date of a has-covered as x_opencti_coverage_last_result (#20949)
    stix_relation = {
        **HAS_COVERED,
        "x_opencti_coverage_last_result": "2026-12-10T08:00:00.000Z",
    }

    sent_input = import_and_get_sent_input(api_client, stix_relation)

    assert sent_input["coverage_last_result"] == "2026-12-10T08:00:00.000Z"


def test_import_relationship_without_last_result(api_client):
    # No date sent: the platform keeps the stored one, or uses the current date at creation
    sent_input = import_and_get_sent_input(api_client, HAS_COVERED)

    assert sent_input["coverage_last_result"] is None
