# coding: utf-8
"""A hunt keeps what it searches when it is shared between platforms."""

from unittest.mock import MagicMock, patch

import pytest

from pycti import Hunt, OpenCTIApiClient, OpenCTIStix2

OCTI_EXTENSION = "extension-definition--ea279b3e-5c71-4632-ac08-831c66a786ba"
REPORT_ID = "report--1b2c3d4e-5f60-5a7b-8c9d-0e1f2a3b4c5d"
INDICATOR_ID = "indicator--a01b2c3d-4e5f-5a6b-8c7d-9e0f1a2b3c4d"
PLATFORM_ID = "identity--c801c762-92e8-58b6-9bcb-6fa805f902cb"
# The same expected value is in the platform: tests/01-unit/modules/hunt/hunt-stix-test.ts
HUNT_ID = "hunt--9d02a6ab-56b8-582b-a07d-34d69973afd4"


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


def test_generate_id_matches_the_platform():
    assert Hunt.generate_id(" Spring Campaign", [REPORT_ID, INDICATOR_ID]) == HUNT_ID
    assert Hunt.generate_id("spring campaign", [INDICATOR_ID, REPORT_ID]) == HUNT_ID
    assert Hunt.generate_id("spring campaign", [REPORT_ID]) != HUNT_ID
    data = {"name": "Spring campaign", "starts_from_refs": [REPORT_ID, INDICATOR_ID]}
    assert Hunt.generate_id_from_data(data) == HUNT_ID


def test_import_sends_the_references_and_organizations(api_client):
    stix_object = {
        "type": "hunt",
        "id": HUNT_ID,
        "name": "Spring campaign",
        "hunt_period_days": 7,
        "starts_from_refs": [REPORT_ID, INDICATOR_ID],
        "hunt_scope_refs": [PLATFORM_ID],
        "extensions": {OCTI_EXTENSION: {"granted_refs": [PLATFORM_ID]}},
    }
    with patch.object(
        api_client, "query", return_value={"data": {"huntAdd": {"id": "hunt"}}}
    ) as query:
        api_client.hunt.import_from_stix2(
            stixObject=stix_object, extras={"object_marking_ids": ["m"]}, update=True
        )
    sent = query.call_args.args[1]["input"]
    assert sent["stix_id"] == HUNT_ID
    assert sent["huntStartsFrom"] == [REPORT_ID, INDICATOR_ID]
    assert sent["huntScope"] == [PLATFORM_ID]
    assert sent["huntLooksFor"] is None
    assert sent["hunt_period_days"] == 7
    assert sent["objectOrganization"] == [PLATFORM_ID]
    assert sent["objectMarking"] == ["m"]
    assert sent["update"] is True


def test_create_refuses_a_hunt_that_starts_from_nothing(api_client):
    with patch.object(api_client, "query") as query:
        assert api_client.hunt.create(name="Hunt", huntStartsFrom=[]) is None
    query.assert_not_called()


def hunts_page(ids, end_cursor=None):
    """One page of the hunts query, followed by another when it has an end cursor."""
    return {
        "data": {
            "hunts": {
                "edges": [{"node": {"id": id}} for id in ids],
                "pageInfo": {
                    "hasNextPage": end_cursor is not None,
                    "endCursor": end_cursor,
                },
            }
        }
    }


def test_list_returns_one_page_unless_all_are_asked(api_client):
    pages = [hunts_page(["a", "b"], end_cursor="cursor-b"), hunts_page(["c"])]
    with patch.object(api_client, "query", side_effect=pages) as query:
        hunts = api_client.hunt.list(search="spring", first=2)
    assert [hunt["id"] for hunt in hunts] == ["a", "b"]
    query.assert_called_once()

    with patch.object(api_client, "query", side_effect=pages) as query:
        hunts = api_client.hunt.list(search="spring", first=2, getAll=True)
    assert [hunt["id"] for hunt in hunts] == ["a", "b", "c"]
    sent = [call.args[1] for call in query.call_args_list]
    assert [variables["after"] for variables in sent] == [None, "cursor-b"]
    assert all(variables["search"] == "spring" for variables in sent)


def test_list_can_return_the_pagination(api_client):
    page = hunts_page(["a"], end_cursor="cursor-a")
    with patch.object(api_client, "query", return_value=page):
        result = api_client.hunt.list(withPagination=True)
    assert [hunt["id"] for hunt in result["entities"]] == ["a"]
    assert result["pagination"]["endCursor"] == "cursor-a"


def test_read_by_id_asks_only_for_the_chosen_attributes(api_client):
    answer = {"data": {"hunt": {"id": "a", "objectMarking": [{"id": "m"}]}}}
    with patch.object(api_client, "query", return_value=answer) as query:
        hunt = api_client.hunt.read(id="a", customAttributes="id objectMarking { id }")
    assert hunt["id"] == "a"
    assert hunt["objectMarkingIds"] == ["m"]
    sent_query, variables = query.call_args.args
    assert variables == {"id": "a"}
    assert "objectMarking { id }" in sent_query
    assert "hypothesis" not in sent_query


def test_read_by_filters_returns_the_first_hunt_or_none(api_client):
    filters = {"mode": "and", "filters": [], "filterGroups": []}
    with patch.object(
        api_client, "query", side_effect=[hunts_page(["a", "b"]), hunts_page([])]
    ) as query:
        assert api_client.hunt.read(filters=filters)["id"] == "a"
        assert api_client.hunt.read(filters=filters) is None
    assert query.call_args.args[1]["filters"] == filters


def test_missing_parameters_send_nothing(api_client):
    with patch.object(api_client, "query") as query:
        assert api_client.hunt.read() is None
        assert api_client.hunt.import_from_stix2() is None
        assert api_client.hunt.delete() is None
    query.assert_not_called()
    assert api_client.app_logger.error.call_count == 3


def test_delete_from_a_bundle_uses_the_hunt_mutation(api_client):
    stix2 = OpenCTIStix2(api_client)
    with patch.object(api_client, "query") as query:
        stix2.element_operation_delete({"type": "hunt", "id": HUNT_ID}, "delete")
    sent_query, variables = query.call_args.args
    assert "huntDelete" in sent_query
    assert variables == {"id": HUNT_ID}


def test_export_names_references_as_the_import_reads_them():
    entity = {"type": "hunt"}
    OpenCTIStix2._add_legacy_nested_refs(
        entity,
        [
            {"relationship_type": "starts-from", "to": {"standard_id": REPORT_ID}},
            {"relationship_type": "starts-from", "to": {"standard_id": INDICATOR_ID}},
            {"relationship_type": "hunt-scope", "to": {"standard_id": PLATFORM_ID}},
        ],
    )
    assert entity["starts_from_refs"] == [REPORT_ID, INDICATOR_ID]
    assert entity["hunt_scope_refs"] == [PLATFORM_ID]


@pytest.mark.parametrize("in_extension", [True, False])
def test_sighting_import_keeps_the_hunt_that_recorded_it(api_client, in_extension):
    stix2 = OpenCTIStix2(api_client)
    stix2.mapping_cache_permanent["vocabularies_definition_fields"] = []
    sighting = {
        "type": "sighting",
        "id": "sighting--5a4f3e2d-1c0b-5a9f-8e7d-6c5b4a392817",
        "first_seen": "2026-12-01T10:00:00.000Z",
        "last_seen": "2026-12-02T10:00:00.000Z",
        "count": 5,
    }
    if in_extension:
        sighting["extensions"] = {
            OCTI_EXTENSION: {"hunt_id": HUNT_ID, "hunt_run_id": "run"}
        }
    else:
        sighting["x_opencti_hunt_id"] = HUNT_ID
        sighting["x_opencti_hunt_run_id"] = "run"
    with patch.object(
        api_client,
        "query",
        return_value={
            "data": {
                "stixSightingRelationshipAdd": {
                    "id": "sighting",
                    "entity_type": "stix-sighting-relationship",
                }
            }
        },
    ) as query:
        stix2.import_sighting(sighting, INDICATOR_ID, PLATFORM_ID)
    sent = query.call_args.args[1]["input"]
    assert sent["x_opencti_hunt_id"] == HUNT_ID
    assert sent["x_opencti_hunt_run_id"] == "run"
