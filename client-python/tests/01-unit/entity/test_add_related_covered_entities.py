import datetime
from unittest.mock import MagicMock, patch

import dateutil.parser
import pytest

from pycti.api.opencti_api_client import OpenCTIApiClient
from pycti.utils.opencti_stix2 import OpenCTIStix2

OPENCTI_EXTENSION_ID = "extension-definition--ea279b3e-5c71-4632-ac08-831c66a786ba"
COVERAGE_INFORMATION = [{"coverage_name": "detection", "coverage_score": 50}]


@pytest.fixture
def local_api_client():
    """A real OpenCTIApiClient instance, without hitting the network."""
    with patch.object(OpenCTIApiClient, "_setup_proxy_certificates"):
        client = OpenCTIApiClient(
            "http://localhost:4000",
            "test-token",
            ssl_verify=False,
            perform_health_check=False,
        )
    client.app_logger = MagicMock()
    return client


def build_item(relationships_config):
    return {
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


def apply_operation(local_api_client, item):
    """Run the operation and return the arguments given to stix_core_relationship.create."""
    stix2 = OpenCTIStix2(local_api_client)
    with patch.object(local_api_client.stix_core_relationship, "create") as create:
        stix2.apply_opencti_operation(item, "add_related_covered_entities", "bundle-1")
    create.assert_called_once()
    return create.call_args.kwargs


class TestAddRelatedCoveredEntities:
    """has-covered pushed for a Security Coverage Result, e.g. by OpenAEV (#20949)."""

    def test_sends_the_current_date_as_modified(self, local_api_client):
        """Without a modified date in the config, the current date is sent, so the platform refreshes the has-covered."""
        item = build_item({"coverage_information": COVERAGE_INFORMATION})
        before = datetime.datetime.now(tz=datetime.timezone.utc)
        kwargs = apply_operation(local_api_client, item)
        after = datetime.datetime.now(tz=datetime.timezone.utc)

        assert kwargs["fromId"] == "security-coverage-result-1"
        assert kwargs["toId"] == item["id"]
        assert kwargs["relationship_type"] == "has-covered"
        assert kwargs["coverage_information"] == COVERAGE_INFORMATION
        modified = dateutil.parser.parse(kwargs["modified"])
        # format_date keeps milliseconds only
        assert before - datetime.timedelta(milliseconds=1) <= modified <= after

    def test_sends_the_modified_date_of_the_config(self, local_api_client):
        """A modified date given in the config (e.g. the simulation date) is sent as is."""
        item = build_item(
            {
                "coverage_information": COVERAGE_INFORMATION,
                "modified": "2026-12-10T08:30:00.000Z",
            }
        )
        kwargs = apply_operation(local_api_client, item)
        assert kwargs["modified"] == "2026-12-10T08:30:00.000Z"
