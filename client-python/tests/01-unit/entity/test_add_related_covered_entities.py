# coding: utf-8
"""has-covered created for a Security Coverage Result by the background task (#20949)."""

from unittest.mock import MagicMock, patch

import pytest

from pycti import OpenCTIApiClient
from pycti.utils.opencti_stix2 import OpenCTIStix2

OPENCTI_EXTENSION_ID = "extension-definition--ea279b3e-5c71-4632-ac08-831c66a786ba"
COVERAGE_INFORMATION = [{"coverage_name": "detection", "coverage_score": 50}]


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


def apply_operation(api_client, relationships_config):
    """Run the operation and return the arguments given to stix_core_relationship.create."""
    item = {
        "id": "vulnerability--0b2a9c3e-7a39-5f3a-9a2a-1f0b9d3c1a11",
        "type": "vulnerability",
        "extensions": {
            OPENCTI_EXTENSION_ID: {
                "opencti_operation": "add_related_covered_entities",
                "security_coverage_result_id": "security-coverage-result-1",
                "relationships_config": relationships_config,
            }
        },
    }
    with patch.object(api_client.stix_core_relationship, "create") as create:
        OpenCTIStix2(api_client).apply_opencti_operation(
            item, "add_related_covered_entities", "bundle-1"
        )
    create.assert_called_once()
    return create.call_args.kwargs


def test_sends_the_last_result_date_of_the_config(api_client):
    # The date of the "Last result" field of the security coverage result form
    kwargs = apply_operation(
        api_client,
        {
            "coverage_information": COVERAGE_INFORMATION,
            "coverage_last_result": "2026-12-10T08:00:00.000Z",
        },
    )

    assert kwargs["fromId"] == "security-coverage-result-1"
    assert kwargs["relationship_type"] == "has-covered"
    assert kwargs["coverage_information"] == COVERAGE_INFORMATION
    assert kwargs["coverage_last_result"] == "2026-12-10T08:00:00.000Z"


def test_sends_no_last_result_date_without_one_in_the_config(api_client):
    # The platform then uses the current date
    kwargs = apply_operation(api_client, {"coverage_information": COVERAGE_INFORMATION})

    assert kwargs["coverage_last_result"] is None
