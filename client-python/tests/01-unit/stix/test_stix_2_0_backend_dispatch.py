"""Unit tests for the STIX 2.0 backend dispatch of the STIX export.

When the caller opts in with ``stix_version=STIX_VERSION_2_0``, the migrated
entity types are serialized by the GraphQL field
``toStix(version: stix_2_0)`` of ``stixCoreObject(id)`` (or
``stixCoreRelationship(id)`` / ``stixSightingRelationship(id)``) instead of the
legacy client-side converter. Without the opt-in, the legacy converter is used, so
the existing exports and the enrichment connectors are unchanged.
"""

import json
from unittest.mock import MagicMock, call, patch

import pytest

from pycti import OpenCTIApiClient, OpenCTIStix2
from pycti.utils.opencti_stix2 import (
    _STIX_2_0_BACKEND_ENTITY_TYPES,
    _STIX_2_0_REBUILT_KEYS,
    STIX_VERSION_2_0,
)

MALWARE_STANDARD_ID = "malware--92ddf766-b27c-5159-8f46-27002bba2f04"
MALWARE_INTERNAL_ID = "internal-uuid-malware-1"
MARKING_ID = "marking-definition--33333333-3333-3333-3333-333333333333"
AUTHOR_ID = "identity--44444444-4444-4444-4444-444444444444"
ORGANIZATION_ID = "identity--55555555-5555-5555-5555-555555555555"


def _fake_client():
    return OpenCTIApiClient(
        "http://fake:4000", "fake", ssl_verify=False, perform_health_check=False
    )


@pytest.fixture
def stix_helper():
    """``OpenCTIStix2`` helper whose API sub-clients are mocked."""
    client = _fake_client()
    client.stix_core_object = MagicMock(name="stix_core_object_client")
    client.stix_nested_ref_relationship = MagicMock(
        name="stix_nested_ref_relationship_client"
    )
    client.stix_nested_ref_relationship.list.return_value = []
    client.stix_core_relationship = MagicMock(name="stix_core_relationship_client")
    client.stix_sighting_relationship = MagicMock(
        name="stix_sighting_relationship_client"
    )
    client.marking_definition = MagicMock(name="marking_definition_client")
    client.marking_definition.to_stix.side_effect = _backend_marking_payload
    return OpenCTIStix2(client)


def _backend_malware_payload():
    """STIX 2.0 Malware as produced by ``convertMalwareToStix`` (backend)."""
    return {
        "id": MALWARE_STANDARD_ID,
        "type": "malware",
        "spec_version": "2.0",
        "name": "Backend Malware",
        "is_family": False,
        "malware_types": ["trojan"],
        "operating_system_refs": ["software--11111111-1111-1111-1111-111111111111"],
        "sample_refs": ["file--22222222-2222-2222-2222-222222222222"],
        "object_marking_refs": [MARKING_ID],
        "created_by_ref": AUTHOR_ID,
        "labels": ["apt"],
        "x_opencti_id": MALWARE_INTERNAL_ID,
        "x_opencti_granted_refs": [ORGANIZATION_ID],
        "x_opencti_type": "Malware",
        "x_opencti_files": [
            {"name": "sample.bin", "uri": "/storage/get/import/Malware/sample.bin"}
        ],
    }


def _raw_graphql_entity(with_import_files=False):
    """Raw GraphQL Malware, as returned by the reader."""
    entity = {
        "id": MALWARE_INTERNAL_ID,
        "standard_id": MALWARE_STANDARD_ID,
        "entity_type": "Malware",
        "parent_types": ["Stix-Domain-Object"],
        "spec_version": "2.1",
        "name": "Backend Malware",
        "createdBy": None,
        "createdById": None,
        "objectMarking": [],
        "objectMarkingIds": [],
        "objectOrganization": [],
    }
    if with_import_files:
        entity["importFiles"] = [
            {
                "id": "import--file--1",
                "name": "sample.bin",
                "metaData": {"mimetype": "application/octet-stream"},
                "objectMarking": [],
            }
        ]
        entity["importFilesIds"] = ["import--file--1"]
    return entity


TLP_AMBER_INTERNAL_ID = "internal-tlp-amber"


def _tlp_amber_marking():
    return {
        "id": TLP_AMBER_INTERNAL_ID,
        "standard_id": MARKING_ID,
        "definition_type": "TLP",
        "definition": "TLP:AMBER",
        "created": "2017-01-20T00:00:00.000Z",
        "modified": "2024-01-01T00:00:00.000Z",
    }


def _backend_marking_payload(id, version=None):
    """STIX 2.0 marking as produced by ``convertMarkingDefinitionToStix``.

    The internal ids are the ones of ``_tlp_amber_marking`` and ``_file_marking``.
    """
    if id == TLP_AMBER_INTERNAL_ID:
        standard_id = MARKING_ID
    else:
        standard_id = "marking-definition--" + id.removesuffix("-id")
    return {
        "id": standard_id,
        "type": "marking-definition",
        "spec_version": "2.0",
        "created": "2017-01-20T00:00:00.000Z",
        "definition_type": "tlp",
        "name": "TLP:AMBER",
        "definition": {"tlp": "amber"},
        "x_opencti_id": id,
        "x_opencti_type": "Marking-Definition",
        "x_opencti_order": 2,
        "x_opencti_color": "#d84315",
    }


# --- Opt-in -----------------------------------------------------------------


def test_generate_export_without_stix_version_uses_legacy_converter(stix_helper):
    """Default behaviour is unchanged: no backend call, legacy output."""
    result = stix_helper.generate_export(_raw_graphql_entity())

    stix_helper.opencti.stix_core_object.to_stix.assert_not_called()
    assert result["spec_version"] == "2.1"
    assert result["x_opencti_id"] == MALWARE_INTERNAL_ID


def test_prepare_export_without_stix_version_keeps_nested_refs(stix_helper):
    """Legacy entities still get their nested refs from the API."""
    stix_helper.prepare_export(stix_helper.generate_export(_raw_graphql_entity()))

    stix_helper.opencti.stix_nested_ref_relationship.list.assert_called_once()


def test_prepare_export_legacy_entity_with_stored_spec_version_2_0(stix_helper):
    """A stored spec_version "2.0" does not switch the legacy export to 2.0."""
    raw_entity = _raw_graphql_entity()
    raw_entity["spec_version"] = "2.0"
    raw_entity["objectMarking"] = [_tlp_amber_marking()]
    raw_entity["objectMarkingIds"] = [MARKING_ID]

    result = stix_helper.prepare_export(stix_helper.generate_export(raw_entity))

    stix_helper.opencti.stix_nested_ref_relationship.list.assert_called_once()
    markings = [obj for obj in result if obj.get("type") == "marking-definition"]
    assert markings[0]["spec_version"] == "2.1"
    stix_helper.opencti.marking_definition.to_stix.assert_not_called()


def test_generate_export_stix_2_0_non_migrated_type_uses_legacy_converter(
    stix_helper,
):
    """A type missing from the migrated types keeps the legacy converter."""
    entity = _raw_graphql_entity()
    entity["entity_type"] = "Not-Migrated-Type"

    result = stix_helper.generate_export(entity, stix_version=STIX_VERSION_2_0)

    stix_helper.opencti.stix_core_object.to_stix.assert_not_called()
    assert result["type"] == "not-migrated-type"


@pytest.mark.parametrize("entity_type", sorted(_STIX_2_0_BACKEND_ENTITY_TYPES))
def test_stix_2_0_backend_entity_types_are_exportable_types(stix_helper, entity_type):
    """Every migrated type is an OpenCTI entity type the export can read.

    A misspelled type (e.g. ``Security-Platform`` for ``SecurityPlatform``)
    would silently keep the legacy converter.
    """
    reader = stix_helper.get_reader(entity_type)

    assert reader in stix_helper.get_readers().values()


# --- Backend dispatch -------------------------------------------------------


def test_generate_export_stix_2_0_delegates_to_backend(stix_helper):
    """The backend payload is returned, with the raw keys kept."""
    backend_payload = _backend_malware_payload()
    stix_helper.opencti.stix_core_object.to_stix.return_value = backend_payload

    raw_entity = _raw_graphql_entity(with_import_files=True)
    result = stix_helper.generate_export(raw_entity, stix_version=STIX_VERSION_2_0)

    stix_helper.opencti.stix_core_object.to_stix.assert_called_once_with(
        id=MALWARE_INTERNAL_ID, version=STIX_VERSION_2_0
    )
    assert result["id"] == MALWARE_STANDARD_ID
    assert result["spec_version"] == "2.0"
    assert result["operating_system_refs"] == backend_payload["operating_system_refs"]
    # Non-empty raw keys are kept, empty ones are dropped as in the legacy export.
    assert result["importFiles"] == raw_entity["importFiles"]
    assert result["importFilesIds"] == raw_entity["importFilesIds"]
    for empty_key in ("createdBy", "objectMarking", "objectOrganization"):
        assert empty_key not in result, f"{empty_key!r} should be dropped"


@pytest.mark.parametrize("rebuilt_key", _STIX_2_0_REBUILT_KEYS)
def test_generate_export_stix_2_0_drops_keys_rebuilt_by_prepare_export(
    stix_helper, rebuilt_key
):
    """Refs and files are rebuilt by ``prepare_export`` with the legacy rules."""
    stix_helper.opencti.stix_core_object.to_stix.return_value = (
        _backend_malware_payload()
    )

    result = stix_helper.generate_export(
        _raw_graphql_entity(), stix_version=STIX_VERSION_2_0
    )

    assert rebuilt_key not in result


def test_generate_export_stix_2_0_raises_when_backend_returns_none(stix_helper):
    """No silent fallback when the backend returns nothing."""
    stix_helper.opencti.stix_core_object.to_stix.return_value = None

    with pytest.raises(ValueError, match="Backend STIX 2.0 conversion"):
        stix_helper.generate_export(
            _raw_graphql_entity(), stix_version=STIX_VERSION_2_0
        )


def test_prepare_export_stix_2_0_skips_nested_ref_enrichment(stix_helper):
    """Without access filter, the backend refs are kept as they are."""
    backend_payload = _backend_malware_payload()
    stix_helper.opencti.stix_core_object.to_stix.return_value = backend_payload
    prepared = stix_helper.generate_export(
        _raw_graphql_entity(), stix_version=STIX_VERSION_2_0
    )

    result = stix_helper.prepare_export(prepared, stix_version=STIX_VERSION_2_0)

    stix_helper.opencti.stix_nested_ref_relationship.list.assert_not_called()
    malware = next(obj for obj in result if obj.get("type") == "malware")
    assert malware["operating_system_refs"] == backend_payload["operating_system_refs"]
    assert malware["sample_refs"] == backend_payload["sample_refs"]


ACCESS_FILTER = {
    "mode": "and",
    "filters": [{"key": "objectMarking", "values": ["green-id"]}],
    "filterGroups": [],
}


def _nested_ref(target_id):
    return {"relationship_type": "sample", "to": {"standard_id": target_id}}


def _mock_nested_refs(stix_helper, all_ids, allowed_ids):
    """Nested refs listed without, then with, the export access filter."""

    def list_nested_refs(**kwargs):
        ids = allowed_ids if kwargs.get("filters") else all_ids
        return [_nested_ref(target_id) for target_id in ids]

    stix_helper.opencti.stix_nested_ref_relationship.list.side_effect = list_nested_refs


def test_prepare_export_stix_2_0_removes_nested_refs_excluded_by_access_filter(
    stix_helper,
):
    """Refs to objects above the export max markings are not exported."""
    backend_payload = _backend_malware_payload()
    stix_helper.opencti.stix_core_object.to_stix.return_value = backend_payload
    operating_system_id = backend_payload["operating_system_refs"][0]
    sample_id = backend_payload["sample_refs"][0]
    _mock_nested_refs(
        stix_helper,
        all_ids=[operating_system_id, sample_id],
        allowed_ids=[operating_system_id],
    )
    prepared = stix_helper.generate_export(
        _raw_graphql_entity(), stix_version=STIX_VERSION_2_0
    )

    result = stix_helper.prepare_export(
        prepared, access_filter=ACCESS_FILTER, stix_version=STIX_VERSION_2_0
    )

    malware = next(obj for obj in result if obj.get("type") == "malware")
    assert malware["operating_system_refs"] == [operating_system_id]
    assert "sample_refs" not in malware
    list_calls = stix_helper.opencti.stix_nested_ref_relationship.list.call_args_list
    assert [call.kwargs.get("filters") for call in list_calls] == [
        None,
        ACCESS_FILTER,
    ]
    # Both lists are complete: a truncated unfiltered list would miss
    # excluded targets beyond its first page.
    assert all(call.kwargs.get("getAll") for call in list_calls)


def test_prepare_export_stix_2_0_access_filter_ignores_non_string_refs(stix_helper):
    """Custom fields ending with `_ref(s)` but holding other values are kept."""
    backend_payload = _backend_malware_payload()
    sample_id = backend_payload["sample_refs"][0]
    backend_payload["x_opencti_cf_source_ref"] = ["source-a", "source-b"]
    backend_payload["x_opencti_cf_links_refs"] = [{"url": "https://example.com"}]
    stix_helper.opencti.stix_core_object.to_stix.return_value = backend_payload
    _mock_nested_refs(stix_helper, all_ids=[sample_id], allowed_ids=[])
    prepared = stix_helper.generate_export(
        _raw_graphql_entity(), stix_version=STIX_VERSION_2_0
    )

    result = stix_helper.prepare_export(
        prepared, access_filter=ACCESS_FILTER, stix_version=STIX_VERSION_2_0
    )

    malware = next(obj for obj in result if obj.get("type") == "malware")
    assert "sample_refs" not in malware
    assert malware["x_opencti_cf_source_ref"] == ["source-a", "source-b"]
    assert malware["x_opencti_cf_links_refs"] == [{"url": "https://example.com"}]


def test_prepare_export_stix_2_0_keeps_nested_refs_allowed_by_access_filter(
    stix_helper,
):
    """Nothing is removed when the access filter excludes no nested ref."""
    backend_payload = _backend_malware_payload()
    stix_helper.opencti.stix_core_object.to_stix.return_value = backend_payload
    ref_ids = backend_payload["operating_system_refs"] + backend_payload["sample_refs"]
    _mock_nested_refs(stix_helper, all_ids=ref_ids, allowed_ids=ref_ids)
    prepared = stix_helper.generate_export(
        _raw_graphql_entity(), stix_version=STIX_VERSION_2_0
    )

    result = stix_helper.prepare_export(
        prepared, access_filter=ACCESS_FILTER, stix_version=STIX_VERSION_2_0
    )

    malware = next(obj for obj in result if obj.get("type") == "malware")
    assert malware["operating_system_refs"] == backend_payload["operating_system_refs"]
    assert malware["sample_refs"] == backend_payload["sample_refs"]


def test_prepare_export_stix_2_0_marking_definition_is_stix_2_0(stix_helper):
    """Marking definitions attached to a STIX 2.0 entity are STIX 2.0."""
    stix_helper.opencti.stix_core_object.to_stix.return_value = (
        _backend_malware_payload()
    )
    raw_entity = _raw_graphql_entity()
    raw_entity["objectMarking"] = [_tlp_amber_marking()]
    raw_entity["objectMarkingIds"] = [MARKING_ID]
    prepared = stix_helper.generate_export(raw_entity, stix_version=STIX_VERSION_2_0)

    result = stix_helper.prepare_export(prepared, stix_version=STIX_VERSION_2_0)

    markings = [obj for obj in result if obj.get("type") == "marking-definition"]
    # From the backend converter, with its custom attributes.
    assert markings == [_backend_marking_payload(TLP_AMBER_INTERNAL_ID)]
    stix_helper.opencti.marking_definition.to_stix.assert_called_once_with(
        id=TLP_AMBER_INTERNAL_ID, version=STIX_VERSION_2_0
    )
    malware = next(obj for obj in result if obj.get("type") == "malware")
    assert malware["object_marking_refs"] == [MARKING_ID]


def _export_malware_with_marking(stix_helper, marking):
    stix_helper.opencti.stix_core_object.to_stix.return_value = (
        _backend_malware_payload()
    )
    raw_entity = _raw_graphql_entity()
    raw_entity["objectMarking"] = [marking]
    raw_entity["objectMarkingIds"] = [marking["id"]]
    return stix_helper.prepare_export(
        stix_helper.generate_export(raw_entity, stix_version=STIX_VERSION_2_0),
        stix_version=STIX_VERSION_2_0,
    )


def test_prepare_export_stix_2_0_marking_definition_is_cached(stix_helper):
    """A marking is read once, until it is modified."""
    marking = _tlp_amber_marking()

    _export_malware_with_marking(stix_helper, marking)
    result = _export_malware_with_marking(stix_helper, marking)

    to_stix = stix_helper.opencti.marking_definition.to_stix
    assert to_stix.call_count == 1
    # The cached marking is not shared with the exported bundle.
    result[0]["name"] = "edited"
    result[0]["definition"]["tlp"] = "edited"
    exported_again = _export_malware_with_marking(stix_helper, marking)[0]
    assert exported_again["name"] == "TLP:AMBER"
    assert exported_again["definition"] == {"tlp": "amber"}

    _export_malware_with_marking(
        stix_helper, {**marking, "modified": "2025-01-01T00:00:00.000Z"}
    )
    assert to_stix.call_count == 2


def test_prepare_export_stix_2_0_marking_without_modified_is_not_cached(
    stix_helper,
):
    marking = {**_tlp_amber_marking(), "modified": None}

    _export_malware_with_marking(stix_helper, marking)
    _export_malware_with_marking(stix_helper, marking)

    assert stix_helper.opencti.marking_definition.to_stix.call_count == 2


def test_export_marking_definition_stix_2_0_without_custom_attributes(stix_helper):
    marking_definition = stix_helper._export_marking_definition(
        _tlp_amber_marking(), is_backend_stix_2_0=True, no_custom_attributes=True
    )

    assert marking_definition["id"] == MARKING_ID
    assert not [key for key in marking_definition if key.startswith("x_")]


@pytest.mark.parametrize(
    "marking, backend_payload",
    [
        # The backend cannot convert the marking (e.g. deleted meanwhile).
        (_tlp_amber_marking(), None),
        # Read without its id (custom attributes): the backend cannot be asked.
        ({**_tlp_amber_marking(), "id": None}, "not called"),
    ],
    ids=["backend-returns-none", "marking-without-id"],
)
def test_export_marking_definition_stix_2_0_falls_back_to_client(
    stix_helper, marking, backend_payload
):
    """The marking is built client-side instead of failing the export."""
    to_stix = stix_helper.opencti.marking_definition.to_stix
    to_stix.side_effect = None
    to_stix.return_value = backend_payload

    marking_definition = stix_helper._export_marking_definition(
        marking, is_backend_stix_2_0=True
    )

    assert to_stix.called == (backend_payload is None)
    assert marking_definition == {
        "type": "marking-definition",
        "spec_version": "2.0",
        "id": MARKING_ID,
        "created": "2017-01-20T00:00:00.000Z",
        "definition_type": "tlp",
        "name": "TLP:AMBER",
        "definition": {"tlp": "amber"},
    }


def test_prepare_export_stix_2_0_file_marking_without_id(stix_helper):
    """A file marking read without its id does not fail the export."""
    marking_without_id = {
        key: value for key, value in _file_marking("green").items() if key != "id"
    }
    with patch.object(
        stix_helper.opencti, "fetch_opencti_file_by_id", return_value="ZmFrZQ=="
    ):
        result = _export_malware_with_file_marking(stix_helper, marking_without_id)

    file_marking = next(
        obj for obj in result if obj.get("id") == "marking-definition--green"
    )
    assert file_marking["spec_version"] == "2.0"
    stix_helper.opencti.marking_definition.to_stix.assert_not_called()


def test_prepare_export_stix_2_0_file_marking_without_custom_attributes(
    stix_helper,
):
    """File markings come from the backend, without their custom attributes."""
    with patch.object(
        stix_helper.opencti, "fetch_opencti_file_by_id", return_value="ZmFrZQ=="
    ):
        result = _export_malware_with_file_marking(
            stix_helper, _file_marking("green"), no_custom_attributes=True
        )

    file_marking = next(
        obj for obj in result if obj.get("id") == "marking-definition--green"
    )
    assert file_marking["spec_version"] == "2.0"
    assert not [key for key in file_marking if key.startswith("x_")]
    stix_helper.opencti.marking_definition.to_stix.assert_called_once_with(
        id="green-id", version=STIX_VERSION_2_0
    )


def _export_malware_with_file_marking(
    stix_helper, file_marking, no_custom_attributes=False
):
    stix_helper.opencti.stix_core_object.to_stix.return_value = (
        _backend_malware_payload()
    )
    raw_entity = _raw_graphql_entity(with_import_files=True)
    raw_entity["importFiles"][0]["objectMarking"] = [file_marking]
    prepared = stix_helper.generate_export(
        raw_entity,
        no_custom_attributes=no_custom_attributes,
        stix_version=STIX_VERSION_2_0,
    )
    return stix_helper.prepare_export(
        prepared,
        no_custom_attributes=no_custom_attributes,
        stix_version=STIX_VERSION_2_0,
    )


def test_prepare_export_stix_2_0_no_custom_attributes_has_no_dangling_marking(
    stix_helper,
):
    """Without custom attributes, markings are dropped as in the legacy export."""
    stix_helper.opencti.stix_core_object.to_stix.return_value = (
        _backend_malware_payload()
    )
    raw_entity = _raw_graphql_entity()
    raw_entity["objectMarking"] = [_tlp_amber_marking()]
    raw_entity["objectMarkingIds"] = [MARKING_ID]
    prepared = stix_helper.generate_export(
        raw_entity, no_custom_attributes=True, stix_version=STIX_VERSION_2_0
    )

    result = stix_helper.prepare_export(
        prepared, no_custom_attributes=True, stix_version=STIX_VERSION_2_0
    )

    assert [obj["type"] for obj in result] == ["malware"]
    assert "object_marking_refs" not in result[0]


def _raw_external_reference(with_file=False):
    external_reference = {
        "source_name": "mitre-attack",
        "description": None,
        "url": "https://example.com/report",
        "hash": None,
        "external_id": "S0001",
        "importFiles": [],
    }
    if with_file:
        external_reference["importFiles"] = [
            {
                "id": "import/External-Reference/report.pdf",
                "name": "report.pdf",
                "metaData": {"mimetype": "application/pdf", "version": None},
            }
        ]
    return external_reference


def test_generate_export_stix_2_0_embeds_external_reference_files(stix_helper):
    """Files attached to external references are embedded, as in legacy."""
    backend_payload = _backend_malware_payload()
    backend_payload["external_references"] = [
        {
            "source_name": "mitre-attack",
            "url": "https://example.com/report",
            "external_id": "S0001",
        }
    ]
    stix_helper.opencti.stix_core_object.to_stix.return_value = backend_payload
    raw_entity = _raw_graphql_entity()
    raw_entity["externalReferences"] = [_raw_external_reference(with_file=True)]

    with patch.object(
        stix_helper.opencti, "fetch_opencti_file_by_id", return_value="ZmFrZQ=="
    ):
        result = stix_helper.generate_export(raw_entity, stix_version=STIX_VERSION_2_0)

    assert result["external_references"] == [
        {
            "source_name": "mitre-attack",
            "url": "https://example.com/report",
            "external_id": "S0001",
            "x_opencti_files": [
                {
                    "name": "report.pdf",
                    "data": "ZmFrZQ==",
                    "mime_type": "application/pdf",
                    "version": None,
                }
            ],
        }
    ]


def _file_marking(definition):
    return {
        "id": f"{definition}-id",
        "standard_id": f"marking-definition--{definition}",
        "definition_type": "TLP",
        "definition": f"TLP:{definition.upper()}",
        "created": "2017-01-20T00:00:00.000Z",
    }


def test_stix_2_0_external_reference_files_follow_export_access_filter(
    stix_helper,
):
    """External reference files above the export markings are not embedded.

    The kept file carries its markings, added to the bundle in STIX 2.0.
    """
    stix_helper.opencti.stix_core_object.to_stix.return_value = (
        _backend_malware_payload()
    )
    stix_helper.opencti.stix_nested_ref_relationship.list.return_value = []
    external_reference = _raw_external_reference()
    external_reference["importFiles"] = [
        {
            "id": f"import/External-Reference/{name}",
            "name": name,
            "metaData": {"mimetype": "text/plain", "version": None},
            "objectMarking": [_file_marking(definition)],
        }
        for name, definition in (("green.txt", "green"), ("red.txt", "red"))
    ]
    raw_entity = _raw_graphql_entity()
    raw_entity["externalReferences"] = [external_reference]
    access_filter = {
        "mode": "and",
        "filters": [
            {
                "key": "objectMarking",
                "mode": "and",
                "operator": "not_eq",
                "values": ["red-id"],
            }
        ],
        "filterGroups": [],
    }

    with patch.object(
        stix_helper.opencti, "fetch_opencti_file_by_id", return_value="ZmFrZQ=="
    ):
        prepared = stix_helper.generate_export(
            raw_entity, access_filter=access_filter, stix_version=STIX_VERSION_2_0
        )
        result = stix_helper.prepare_export(
            prepared, access_filter=access_filter, stix_version=STIX_VERSION_2_0
        )

    malware = next(obj for obj in result if obj.get("type") == "malware")
    files = malware["external_references"][0]["x_opencti_files"]
    assert [file["name"] for file in files] == ["green.txt"]
    assert files[0]["object_marking_refs"] == ["marking-definition--green"]
    file_marking = next(
        obj for obj in result if obj.get("id") == "marking-definition--green"
    )
    assert file_marking["spec_version"] == "2.0"
    assert file_marking["x_opencti_id"] == "green-id"
    assert not any(obj.get("id") == "marking-definition--red" for obj in result)


def test_generate_export_stix_2_0_no_custom_attributes_drops_legacy_keys(
    stix_helper,
):
    """Without custom attributes, the keys omitted by legacy are omitted too."""
    backend_payload = _backend_malware_payload()
    backend_payload["kill_chain_phases"] = [
        {
            "kill_chain_name": "mitre-attack",
            "phase_name": "execution",
            "x_opencti_order": 1,
        }
    ]
    backend_payload["external_references"] = [{"source_name": "mitre-attack"}]
    stix_helper.opencti.stix_core_object.to_stix.return_value = backend_payload
    raw_entity = _raw_graphql_entity()
    raw_entity["externalReferences"] = [_raw_external_reference()]

    result = stix_helper.generate_export(
        raw_entity, no_custom_attributes=True, stix_version=STIX_VERSION_2_0
    )

    assert "kill_chain_phases" not in result
    assert "external_references" not in result


def test_generate_export_stix_2_0_without_external_references(stix_helper):
    """No raw external reference: no `external_references` key."""
    backend_payload = _backend_malware_payload()
    backend_payload["external_references"] = []
    stix_helper.opencti.stix_core_object.to_stix.return_value = backend_payload

    result = stix_helper.generate_export(
        _raw_graphql_entity(), stix_version=STIX_VERSION_2_0
    )

    assert "external_references" not in result


def test_prepare_export_stix_2_0_restricted_author_has_no_created_by_ref(
    stix_helper,
):
    """A restricted author is left out, as in the legacy export."""
    stix_helper.opencti.stix_core_object.to_stix.return_value = (
        _backend_malware_payload()
    )
    raw_entity = _raw_graphql_entity()
    raw_entity["createdBy"] = {
        "id": "restricted",
        "standard_id": AUTHOR_ID,
        "entity_type": "Organization",
        "name": "Restricted",
        "identity_class": "Restricted",
    }
    raw_entity["createdById"] = "restricted"
    prepared = stix_helper.generate_export(raw_entity, stix_version=STIX_VERSION_2_0)

    result = stix_helper.prepare_export(prepared, stix_version=STIX_VERSION_2_0)

    assert [obj["type"] for obj in result] == ["malware"]
    assert "created_by_ref" not in result[0]


def test_prepare_export_stix_2_0_full_mode(stix_helper):
    """Full mode traverses relations, propagates the version, embeds files."""
    stix_helper.opencti.stix_core_object.to_stix.return_value = (
        _backend_malware_payload()
    )
    relationship = {
        "id": "rel-1",
        "from": {"id": MALWARE_INTERNAL_ID},
        "to": {"id": "other-1", "entity_type": "Tool", "parent_types": []},
    }
    stix_helper.opencti.stix_core_relationship.list.return_value = [relationship]
    stix_helper.opencti.stix_sighting_relationship.list.return_value = []
    prepared = stix_helper.generate_export(
        _raw_graphql_entity(with_import_files=True), stix_version=STIX_VERSION_2_0
    )
    # Ref expansion through the readers is out of scope here.
    for ref_key in ("operating_system_refs", "sample_refs"):
        prepared.pop(ref_key)

    with (
        patch.object(
            stix_helper.opencti, "fetch_opencti_file_by_id", return_value="ZmFrZQ=="
        ),
        patch.object(
            stix_helper,
            "generate_export",
            return_value={"id": "relationship--1", "type": "relationship"},
        ) as generate_export,
        patch.object(
            stix_helper,
            "prepare_export",
            side_effect=lambda **kwargs: [kwargs["entity"]],
        ) as prepare_export,
        patch.object(stix_helper, "get_reader", return_value=lambda **_: None),
    ):
        # Call the real method: the patched one only stubs the recursion.
        result = OpenCTIStix2.prepare_export(
            stix_helper, prepared, mode="full", stix_version=STIX_VERSION_2_0
        )

    call_kwargs = stix_helper.opencti.stix_core_relationship.list.call_args.kwargs
    assert call_kwargs["fromOrToId"] == MALWARE_INTERNAL_ID
    generate_export.assert_called_once_with(
        relationship, access_filter=None, stix_version=STIX_VERSION_2_0
    )
    assert prepare_export.call_args.kwargs["stix_version"] == STIX_VERSION_2_0
    stix_helper.opencti.stix_nested_ref_relationship.list.assert_not_called()
    malware = next(obj for obj in result if obj.get("type") == "malware")
    assert malware["x_opencti_files"][0]["name"] == "sample.bin"
    assert malware["x_opencti_files"][0]["data"] == "ZmFrZQ=="


def test_get_stix_bundle_propagates_stix_version(stix_helper):
    """The public entry point passes the version down to the converter."""
    stix_helper.opencti.stix_core_object.to_stix.return_value = (
        _backend_malware_payload()
    )
    with patch.object(
        stix_helper,
        "get_reader",
        return_value=lambda **_: _raw_graphql_entity(),
    ):
        bundle = stix_helper.get_stix_bundle_or_object_from_entity_id(
            entity_type="Malware",
            entity_id=MALWARE_INTERNAL_ID,
            stix_version=STIX_VERSION_2_0,
        )

    malware = next(obj for obj in bundle["objects"] if obj.get("type") == "malware")
    assert malware["spec_version"] == "2.0"


@pytest.mark.parametrize("stix_version", [None, STIX_VERSION_2_0])
def test_prepare_export_full_mode_skips_non_string_refs(stix_helper, stix_version):
    """List-valued custom fields ending with `_ref(s)` are not resolved."""
    sample_id = "file--22222222-2222-2222-2222-222222222222"
    stix_helper.opencti.stix_core_object.to_stix.return_value = (
        _backend_malware_payload()
    )
    stix_helper.opencti.stix_core_relationship.list.return_value = []
    stix_helper.opencti.stix_sighting_relationship.list.return_value = []
    prepared = stix_helper.generate_export(
        _raw_graphql_entity(), stix_version=stix_version
    )
    prepared.pop("operating_system_refs", None)
    prepared["sample_refs"] = [sample_id]
    prepared["x_opencti_cf_source_ref"] = ["source-a", "source-b"]
    prepared["x_opencti_cf_links_refs"] = [{"url": "https://example.com"}]
    reader = MagicMock(return_value=None)

    with (
        patch.object(stix_helper, "get_reader", return_value=reader),
        patch.object(
            stix_helper, "prepare_id_filters_export", side_effect=lambda id, _: id
        ),
    ):
        result = stix_helper.prepare_export(
            prepared, mode="full", stix_version=stix_version
        )

    assert [call.kwargs["filters"] for call in reader.call_args_list] == [sample_id]
    malware = next(obj for obj in result if obj.get("type") == "malware")
    assert malware["x_opencti_cf_source_ref"] == ["source-a", "source-b"]


# --- Containers and data source ---------------------------------------------

REPORT_STANDARD_ID = "report--66666666-6666-6666-6666-666666666666"
INTRUSION_SET_ID = "intrusion-set--77777777-7777-7777-7777-777777777777"
NOTE_ID = "note--88888888-8888-8888-8888-888888888888"
DATA_COMPONENT_ID = "x-mitre-data-component--99999999-9999-9999-9999-999999999999"
DATA_SOURCE_ID = "x-mitre-data-source--aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"


def _contained_object(object_id, standard_id, entity_type, parent_types):
    return {
        "id": object_id,
        "standard_id": standard_id,
        "entity_type": entity_type,
        "parent_types": parent_types,
    }


def test_prepare_export_stix_2_0_container_rebuilds_object_refs(stix_helper):
    """``object_refs`` follows the legacy filtering of each container type."""
    stix_helper.opencti.stix_core_object.to_stix.return_value = {
        "id": REPORT_STANDARD_ID,
        "type": "report",
        "spec_version": "2.0",
        "name": "Backend Report",
        # The backend keeps the Note, the legacy export filters it out.
        "object_refs": [INTRUSION_SET_ID, NOTE_ID],
        "x_opencti_id": "internal-report",
        "x_opencti_type": "Report",
    }
    contained_objects = [
        _contained_object(
            "internal-intrusion-set",
            INTRUSION_SET_ID,
            "Intrusion-Set",
            ["Stix-Domain-Object"],
        ),
        _contained_object("internal-note", NOTE_ID, "Note", ["Stix-Domain-Object"]),
        _contained_object(
            "internal-ref",
            "relationship--bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
            "object",
            ["basic-relationship", "stix-ref-relationship"],
        ),
    ]
    raw_report = {
        **_raw_graphql_entity(),
        "id": "internal-report",
        "standard_id": REPORT_STANDARD_ID,
        "entity_type": "Report",
        "objects": contained_objects,
        "objectsIds": [item["id"] for item in contained_objects],
    }

    prepared = stix_helper.generate_export(raw_report, stix_version=STIX_VERSION_2_0)
    assert prepared["objects"] == contained_objects
    result = stix_helper.prepare_export(prepared, stix_version=STIX_VERSION_2_0)

    report = next(obj for obj in result if obj["type"] == "report")
    assert report["object_refs"] == [INTRUSION_SET_ID]
    assert "objects" not in report


def test_prepare_export_stix_2_0_data_component_embeds_data_source(stix_helper):
    """The Data-Source is added to the bundle, as in the legacy export."""
    backend_payloads = {
        "internal-data-component": {
            "id": DATA_COMPONENT_ID,
            "type": "x-mitre-data-component",
            "spec_version": "2.0",
            "name": "Backend Data Component",
            "x_mitre_data_source_ref": DATA_SOURCE_ID,
            "x_opencti_id": "internal-data-component",
            "x_opencti_type": "Data-Component",
        },
        "internal-data-source": {
            "id": DATA_SOURCE_ID,
            "type": "x-mitre-data-source",
            "spec_version": "2.0",
            "name": "Backend Data Source",
            "x_opencti_id": "internal-data-source",
            "x_opencti_type": "Data-Source",
        },
    }

    def to_stix(id, version):
        return dict(backend_payloads[id])

    stix_helper.opencti.stix_core_object.to_stix.side_effect = to_stix
    raw_data_component = {
        **_raw_graphql_entity(),
        "id": "internal-data-component",
        "standard_id": "data-component--99999999-9999-9999-9999-999999999999",
        "entity_type": "Data-Component",
        "dataSource": {
            "id": "internal-data-source",
            "standard_id": "data-source--aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            "entity_type": "Data-Source",
            "parent_types": ["Stix-Domain-Object"],
        },
        "dataSourceId": "internal-data-source",
    }

    prepared = stix_helper.generate_export(
        raw_data_component, stix_version=STIX_VERSION_2_0
    )
    assert "x_mitre_data_source_ref" not in prepared
    result = stix_helper.prepare_export(prepared, stix_version=STIX_VERSION_2_0)

    assert [obj["id"] for obj in result] == [DATA_SOURCE_ID, DATA_COMPONENT_ID]
    data_component = result[1]
    assert data_component["x_mitre_data_source_ref"] == DATA_SOURCE_ID
    assert "dataSource" not in data_component
    assert result[0]["spec_version"] == "2.0"


# --- Observables ------------------------------------------------------------

EMAIL_MESSAGE_ID = "email-message--66666666-6666-6666-6666-666666666666"
EMAIL_ADDR_ID = "email-addr--77777777-7777-7777-7777-777777777777"
MIME_PART_ID = "email-mime-part-type--88888888-8888-8888-8888-888888888888"
FILE_ID = "file--99999999-9999-9999-9999-999999999999"
USER_ACCOUNT_ID = "user-account--aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
REGISTRY_VALUE_ID = "windows-registry-value-type--bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"


def _backend_sco_payload(stix_type, entity_type, **keys):
    """STIX 2.0 observable as produced by ``buildStixCyberObservable``."""
    return {
        "id": f"{stix_type}--cccccccc-cccc-cccc-cccc-cccccccccccc",
        "type": stix_type,
        "spec_version": "2.0",
        "x_opencti_id": f"internal-{stix_type}",
        "x_opencti_type": entity_type,
        "x_opencti_created_by_ref": AUTHOR_ID,
        "x_opencti_labels": ["apt"],
        "x_opencti_external_references": [{"source_name": "backend"}],
        **keys,
    }


def _raw_sco(stix_type, entity_type):
    """Raw GraphQL observable, as returned by the reader."""
    return {
        **_raw_graphql_entity(),
        "id": f"internal-{stix_type}",
        "standard_id": f"{stix_type}--cccccccc-cccc-cccc-cccc-cccccccccccc",
        "entity_type": entity_type,
        "parent_types": ["Stix-Cyber-Observable"],
    }


def _sco_nested_ref(relationship_type, target_id):
    return {"relationship_type": relationship_type, "to": {"standard_id": target_id}}


def _export_backend_sco(stix_helper, payload, raw_entity, access_filter=None):
    stix_helper.opencti.stix_core_object.to_stix.return_value = payload
    prepared = stix_helper.generate_export(
        raw_entity, access_filter=access_filter, stix_version=STIX_VERSION_2_0
    )
    result = stix_helper.prepare_export(
        prepared, access_filter=access_filter, stix_version=STIX_VERSION_2_0
    )
    return next(obj for obj in result if obj["type"] == payload["type"])


@pytest.mark.parametrize(
    "entity_type",
    ["StixFile", "IPv4-Addr", "Email-Mime-Part-Type", "Windows-Registry-Value-Type"],
)
def test_stix_2_0_backend_entity_types_include_observables(entity_type):
    """Observables are listed with their OpenCTI entity type (`StixFile`)."""
    assert entity_type in _STIX_2_0_BACKEND_ENTITY_TYPES


@pytest.mark.parametrize("entity_type", ["File", "Simple-Observable"])
def test_stix_2_0_backend_entity_types_exclude_non_stored_observable_types(
    entity_type,
):
    assert entity_type not in _STIX_2_0_BACKEND_ENTITY_TYPES


def test_prepare_export_stix_2_0_observable_restricted_author_has_no_created_by_ref(
    stix_helper,
):
    """The backend `x_opencti_created_by_ref` is rebuilt with the legacy rules."""
    raw_entity = _raw_sco("ipv4-addr", "IPv4-Addr")
    raw_entity["createdBy"] = {
        "id": "restricted",
        "standard_id": AUTHOR_ID,
        "entity_type": "Organization",
        "name": "Restricted",
        "identity_class": "Restricted",
    }
    raw_entity["createdById"] = "restricted"

    observable = _export_backend_sco(
        stix_helper,
        _backend_sco_payload("ipv4-addr", "IPv4-Addr", value="198.51.100.1"),
        raw_entity,
    )

    assert "x_opencti_created_by_ref" not in observable
    assert "created_by_ref" not in observable


def test_generate_export_stix_2_0_observable_uses_legacy_external_references(
    stix_helper,
):
    """`x_opencti_external_references` is replaced by `external_references`.

    The legacy `external_references` embed the attached files, which the
    backend `x_opencti_external_references` do not.
    """
    stix_helper.opencti.stix_core_object.to_stix.return_value = _backend_sco_payload(
        "credential",
        "Credential",
        value="user:secret",
        external_references=[{"source_name": "backend"}],
    )
    raw_entity = _raw_sco("credential", "Credential")
    raw_entity["externalReferences"] = [_raw_external_reference(with_file=True)]

    with patch.object(
        stix_helper.opencti, "fetch_opencti_file_by_id", return_value="ZmFrZQ=="
    ):
        result = stix_helper.generate_export(raw_entity, stix_version=STIX_VERSION_2_0)

    assert "x_opencti_external_references" not in result
    assert result["external_references"] == [
        {
            "source_name": "mitre-attack",
            "url": "https://example.com/report",
            "external_id": "S0001",
            "x_opencti_files": [
                {
                    "name": "report.pdf",
                    "data": "ZmFrZQ==",
                    "mime_type": "application/pdf",
                    "version": None,
                }
            ],
        }
    ]


def test_generate_export_stix_2_0_x509_certificate_has_flat_extensions(stix_helper):
    """The X509 v3 extensions are flat keys, as in the legacy export."""
    stix_helper.opencti.stix_core_object.to_stix.return_value = _backend_sco_payload(
        "x509-certificate",
        "X509-Certificate",
        serial_number="77",
        x509_v3_extensions={"basic_constraints": "CA:FALSE", "key_usage": "digital"},
    )

    result = stix_helper.generate_export(
        _raw_sco("x509-certificate", "X509-Certificate"),
        stix_version=STIX_VERSION_2_0,
    )

    assert "x509_v3_extensions" not in result
    assert result["basic_constraints"] == "CA:FALSE"
    assert result["key_usage"] == "digital"


def test_prepare_export_stix_2_0_email_message_rebuilds_legacy_refs(stix_helper):
    """Inline MIME parts and contained refs become the legacy nested refs."""
    stix_helper.opencti.stix_nested_ref_relationship.list.return_value = [
        _sco_nested_ref("from", EMAIL_ADDR_ID),
        _sco_nested_ref("body-multipart", MIME_PART_ID),
        _sco_nested_ref("contains", FILE_ID),
    ]
    payload = _backend_sco_payload(
        "email-message",
        "Email-Message",
        subject="Subject",
        from_ref=EMAIL_ADDR_ID,
        body_multipart=[{"content_type": "text/plain", "body": "part"}],
        x_opencti_contains_refs=[FILE_ID],
    )

    email_message = _export_backend_sco(
        stix_helper,
        payload,
        _raw_sco("email-message", "Email-Message"),
        access_filter=ACCESS_FILTER,
    )

    assert email_message["from_ref"] == EMAIL_ADDR_ID
    assert email_message["body_multipart_refs"] == [MIME_PART_ID]
    assert email_message["contains_refs"] == [FILE_ID]
    assert "body_multipart" not in email_message
    assert "x_opencti_contains_refs" not in email_message
    # The rebuilt refs are read with the export access filter, and that
    # listing is reused to remove the refs the filter excludes.
    assert stix_helper.opencti.stix_nested_ref_relationship.list.call_args_list == [
        call(fromId="internal-email-message", filters=ACCESS_FILTER, getAll=True),
        call(fromId="internal-email-message", getAll=True),
    ]


def test_prepare_export_stix_2_0_email_message_drops_refs_excluded_by_filter(
    stix_helper,
):
    """A MIME part above the export max markings is not referenced."""
    allowed = [_sco_nested_ref("body-multipart", MIME_PART_ID)]
    excluded = _sco_nested_ref(
        "body-multipart", "email-mime-part-type--eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee"
    )

    def list_nested_refs(**kwargs):
        return allowed if kwargs.get("filters") else allowed + [excluded]

    stix_helper.opencti.stix_nested_ref_relationship.list.side_effect = list_nested_refs
    payload = _backend_sco_payload(
        "email-message",
        "Email-Message",
        body_multipart=[{"body": "kept"}, {"body": "excluded"}],
    )

    email_message = _export_backend_sco(
        stix_helper,
        payload,
        _raw_sco("email-message", "Email-Message"),
        access_filter=ACCESS_FILTER,
    )

    assert email_message["body_multipart_refs"] == [MIME_PART_ID]


def test_prepare_export_stix_2_0_drops_excluded_ref_to_a_shared_target(stix_helper):
    """An excluded ref is removed even if an allowed ref has the same target."""
    allowed = [_sco_nested_ref("to", EMAIL_ADDR_ID)]
    excluded = _sco_nested_ref("from", EMAIL_ADDR_ID)

    def list_nested_refs(**kwargs):
        return allowed if kwargs.get("filters") else allowed + [excluded]

    stix_helper.opencti.stix_nested_ref_relationship.list.side_effect = list_nested_refs
    payload = _backend_sco_payload(
        "email-message",
        "Email-Message",
        from_ref=EMAIL_ADDR_ID,
        to_refs=[EMAIL_ADDR_ID],
    )

    email_message = _export_backend_sco(
        stix_helper,
        payload,
        _raw_sco("email-message", "Email-Message"),
        access_filter=ACCESS_FILTER,
    )

    assert "from_ref" not in email_message
    assert email_message["to_refs"] == [EMAIL_ADDR_ID]


@pytest.mark.parametrize("stix_version", [None, STIX_VERSION_2_0])
def test_prepare_export_skips_nested_refs_to_unreadable_targets(
    stix_helper, stix_version
):
    """A nested ref whose target the user cannot read has a null `to`."""
    stix_helper.opencti.stix_nested_ref_relationship.list.return_value = [
        {"relationship_type": "values", "to": None},
        _sco_nested_ref("values", REGISTRY_VALUE_ID),
    ]
    stix_helper.opencti.stix_core_object.to_stix.return_value = _backend_sco_payload(
        "windows-registry-key", "Windows-Registry-Key", key="HKEY_LOCAL_MACHINE"
    )
    raw_entity = _raw_sco("windows-registry-key", "Windows-Registry-Key")
    raw_entity["attribute_key"] = "HKEY_LOCAL_MACHINE"

    result = stix_helper.prepare_export(
        stix_helper.generate_export(raw_entity, stix_version=stix_version),
        stix_version=stix_version,
    )

    registry_key = next(obj for obj in result if obj["type"] == "windows-registry-key")
    assert registry_key["values_refs"] == [REGISTRY_VALUE_ID]


def test_prepare_export_stix_2_0_email_addr_has_multiple_belongs_to_refs(
    stix_helper,
):
    stix_helper.opencti.stix_nested_ref_relationship.list.return_value = [
        _sco_nested_ref("obs_belongs-to", USER_ACCOUNT_ID)
    ]
    payload = _backend_sco_payload(
        "email-addr",
        "Email-Addr",
        value="user@example.com",
        belongs_to_ref=USER_ACCOUNT_ID,
    )

    email_addr = _export_backend_sco(
        stix_helper, payload, _raw_sco("email-addr", "Email-Addr")
    )

    assert email_addr["belongs_to_refs"] == [USER_ACCOUNT_ID]
    assert "belongs_to_ref" not in email_addr


def test_prepare_export_stix_2_0_windows_registry_key_has_values_refs(stix_helper):
    stix_helper.opencti.stix_nested_ref_relationship.list.return_value = [
        _sco_nested_ref("values", REGISTRY_VALUE_ID),
        _sco_nested_ref("creator-user", USER_ACCOUNT_ID),
    ]
    payload = _backend_sco_payload(
        "windows-registry-key",
        "Windows-Registry-Key",
        key="HKEY_LOCAL_MACHINE\\Software",
        values=[{"name": "v1", "data": "d1", "data_type": "REG_SZ"}],
        creator_user_ref=USER_ACCOUNT_ID,
    )

    registry_key = _export_backend_sco(
        stix_helper, payload, _raw_sco("windows-registry-key", "Windows-Registry-Key")
    )

    assert registry_key["values_refs"] == [REGISTRY_VALUE_ID]
    assert "values" not in registry_key
    assert registry_key["creator_user_ref"] == USER_ACCOUNT_ID


def test_prepare_export_stix_2_0_observable_without_replaced_refs_skips_listing(
    stix_helper,
):
    """Only the types with a replaced key read the nested refs again."""
    payload = _backend_sco_payload(
        "domain-name",
        "Domain-Name",
        value="example.com",
        resolves_to_refs=["ipv4-addr--dddddddd-dddd-dddd-dddd-dddddddddddd"],
    )

    domain = _export_backend_sco(
        stix_helper, payload, _raw_sco("domain-name", "Domain-Name")
    )

    stix_helper.opencti.stix_nested_ref_relationship.list.assert_not_called()
    assert domain["resolves_to_refs"] == payload["resolves_to_refs"]
    assert domain["x_opencti_labels"] == ["apt"]


# --- Relationships ----------------------------------------------------------

RELATIONSHIP_ID = "relationship--abababab-abab-abab-abab-abababababab"
SIGHTING_ID = "sighting--cdcdcdcd-cdcd-cdcd-cdcd-cdcdcdcdcdcd"
TOOL_ID = "tool--efefefef-efef-efef-efef-efefefefefef"
_CORE_RELATIONSHIP_PARENT_TYPES = [
    "basic-relationship",
    "stix-relationship",
    "stix-core-relationship",
]
_ACCESS_FILTER = {
    "mode": "and",
    "filters": [
        {
            "key": "objectMarking",
            "mode": "and",
            "operator": "not_eq",
            "values": ["internal-tlp-red"],
        }
    ],
    "filterGroups": [],
}


def _endpoint(internal_id, standard_id, entity_type):
    return {
        "id": internal_id,
        "standard_id": standard_id,
        "entity_type": entity_type,
        "parent_types": ["Stix-Domain-Object"],
    }


def _raw_relationship():
    """Raw GraphQL ``uses`` relationship, as returned by the reader."""
    return {
        **_raw_graphql_entity(),
        "id": "internal-relationship",
        "standard_id": RELATIONSHIP_ID,
        # The entity type of a core relationship is its relationship type.
        "entity_type": "uses",
        "parent_types": _CORE_RELATIONSHIP_PARENT_TYPES,
        "relationship_type": "uses",
        "from": _endpoint("internal-intrusion-set", INTRUSION_SET_ID, "Intrusion-Set"),
        "to": _endpoint("internal-tool", TOOL_ID, "Tool"),
    }


def _backend_relationship_payload():
    """STIX 2.0 relationship as produced by ``convertRelationToStix``."""
    return {
        "id": RELATIONSHIP_ID,
        "type": "relationship",
        "spec_version": "2.0",
        "relationship_type": "uses",
        "source_ref": INTRUSION_SET_ID,
        "target_ref": TOOL_ID,
        "x_opencti_id": "internal-relationship",
        "x_opencti_type": "uses",
    }


def _raw_sighting():
    """Raw GraphQL sighting, as returned by the reader."""
    return {
        **_raw_graphql_entity(),
        "id": "internal-sighting",
        "standard_id": SIGHTING_ID,
        "entity_type": "stix-sighting-relationship",
        "parent_types": ["basic-relationship", "stix-relationship"],
        "attribute_count": 3,
        "x_opencti_negative": True,
        "objectMarking": [_tlp_amber_marking()],
        "objectMarkingIds": ["internal-tlp-amber"],
        "from": _endpoint("internal-intrusion-set", INTRUSION_SET_ID, "Intrusion-Set"),
        "to": _endpoint("internal-organization", ORGANIZATION_ID, "Organization"),
    }


def _backend_sighting_payload():
    """STIX 2.0 sighting as produced by ``convertSightingToStix``."""
    return {
        "id": SIGHTING_ID,
        "type": "sighting",
        "spec_version": "2.0",
        "count": 3,
        "sighting_of_ref": INTRUSION_SET_ID,
        "where_sighted_refs": [ORGANIZATION_ID],
        "object_marking_refs": [MARKING_ID],
        "x_opencti_negative": True,
        "x_opencti_id": "internal-sighting",
        "x_opencti_type": "stix-sighting-relationship",
    }


def _readable_objects(stix_helper, readable_ids):
    """Only the given internal ids pass the export access filter."""

    def list_objects(filters):
        groups = filters["filterGroups"]
        ids_filter = groups[0]["filters"][0] if groups else filters["filters"][0]
        return [
            {"id": value} for value in ids_filter["values"] if value in readable_ids
        ]

    stix_helper.opencti.opencti_stix_object_or_stix_relationship = MagicMock()
    stix_helper.opencti.opencti_stix_object_or_stix_relationship.list.side_effect = (
        list_objects
    )


def test_stix_2_0_backend_entity_types_include_relationships():
    assert {
        "stix-core-relationship",
        "stix-sighting-relationship",
    } <= _STIX_2_0_BACKEND_ENTITY_TYPES


def test_generate_export_without_stix_version_keeps_legacy_relationship(stix_helper):
    result = stix_helper.generate_export(_raw_relationship())

    stix_helper.opencti.stix_core_relationship.to_stix.assert_not_called()
    assert result["spec_version"] == "2.1"
    assert result["type"] == "uses"


def test_generate_export_stix_2_0_relationship_uses_relationship_to_stix(stix_helper):
    """Routed on the abstract type, read from ``stixCoreRelationship``."""
    stix_helper.opencti.stix_core_relationship.to_stix.return_value = (
        _backend_relationship_payload()
    )
    raw_relationship = _raw_relationship()

    prepared = stix_helper.generate_export(
        raw_relationship, stix_version=STIX_VERSION_2_0
    )

    stix_helper.opencti.stix_core_relationship.to_stix.assert_called_once_with(
        id="internal-relationship", version=STIX_VERSION_2_0
    )
    stix_helper.opencti.stix_core_object.to_stix.assert_not_called()
    # Rebuilt by prepare_export from the raw source and target.
    assert "source_ref" not in prepared
    assert "target_ref" not in prepared
    assert prepared["from"] == raw_relationship["from"]
    assert prepared["to"] == raw_relationship["to"]


def test_prepare_export_stix_2_0_relationship_rebuilds_source_and_target(
    stix_helper,
):
    stix_helper.opencti.stix_core_relationship.to_stix.return_value = (
        _backend_relationship_payload()
    )
    _readable_objects(stix_helper, {"internal-intrusion-set", "internal-tool"})

    result = stix_helper.prepare_export(
        stix_helper.generate_export(_raw_relationship(), stix_version=STIX_VERSION_2_0),
        stix_version=STIX_VERSION_2_0,
    )

    assert len(result) == 1
    relationship = result[0]
    assert relationship["type"] == "relationship"
    assert relationship["spec_version"] == "2.0"
    assert relationship["source_ref"] == INTRUSION_SET_ID
    assert relationship["target_ref"] == TOOL_ID
    assert "from" not in relationship
    assert "to" not in relationship


def test_prepare_export_stix_2_0_relationship_drops_target_excluded_by_filter(
    stix_helper,
):
    """As in the legacy export, no ref to an endpoint the filter excludes."""
    stix_helper.opencti.stix_core_relationship.to_stix.return_value = (
        _backend_relationship_payload()
    )
    _readable_objects(stix_helper, {"internal-intrusion-set"})

    result = stix_helper.prepare_export(
        stix_helper.generate_export(
            _raw_relationship(),
            access_filter=_ACCESS_FILTER,
            stix_version=STIX_VERSION_2_0,
        ),
        access_filter=_ACCESS_FILTER,
        stix_version=STIX_VERSION_2_0,
    )

    relationship = result[0]
    assert relationship["source_ref"] == INTRUSION_SET_ID
    assert "target_ref" not in relationship
    # A relationship has no nested refs to filter.
    stix_helper.opencti.stix_nested_ref_relationship.list.assert_not_called()


@pytest.mark.parametrize("stix_version", [None, STIX_VERSION_2_0])
def test_prepare_export_sighting_with_unreadable_endpoint(stix_helper, stix_version):
    """No ref to an endpoint the user cannot read, and no error."""
    stix_helper.opencti.stix_sighting_relationship.to_stix.return_value = (
        _backend_sighting_payload()
    )
    _readable_objects(stix_helper, {"internal-organization"})
    # The reader returns a null source when the user cannot read it.
    raw_sighting = {**_raw_sighting(), "from": None}

    result = stix_helper.prepare_export(
        stix_helper.generate_export(raw_sighting, stix_version=stix_version),
        stix_version=stix_version,
    )

    sighting = next(obj for obj in result if obj["id"] == SIGHTING_ID)
    assert sighting["type"] == "sighting"
    assert "sighting_of_ref" not in sighting
    assert sighting["where_sighted_refs"] == [ORGANIZATION_ID]


@pytest.mark.parametrize(
    "raw_entity, client_name",
    [
        (_raw_relationship, "stix_core_relationship"),
        (_raw_sighting, "stix_sighting_relationship"),
    ],
    ids=["relationship", "sighting"],
)
def test_stix_2_0_relationship_without_backend_payload_uses_legacy_converter(
    stix_helper, raw_entity, client_name
):
    """The backend does not convert a relationship with an unreadable endpoint.

    It is exported by the legacy converter instead, without that endpoint ref,
    rather than failing the whole export.
    """
    getattr(stix_helper.opencti, client_name).to_stix.return_value = None
    # The user cannot read the target of the relationship / the sighted object.
    _readable_objects(stix_helper, {"internal-intrusion-set"})

    with patch.object(stix_helper.opencti.app_logger, "warning") as warning:
        prepared = stix_helper.generate_export(
            raw_entity(), stix_version=STIX_VERSION_2_0
        )
    result = stix_helper.prepare_export(prepared, stix_version=STIX_VERSION_2_0)

    warning.assert_called_once()
    exported = result[-1]
    assert exported["spec_version"] == "2.1"
    assert exported["type"] in ("relationship", "sighting")
    assert exported.get("source_ref", exported.get("sighting_of_ref")) == (
        INTRUSION_SET_ID
    )
    assert "target_ref" not in exported
    assert "where_sighted_refs" not in exported


def test_generate_export_stix_2_0_ref_relationship_uses_legacy_converter(
    stix_helper,
):
    """Only core relationships and sightings are routed to the backend."""
    raw_ref_relationship = {
        **_raw_relationship(),
        "entity_type": "object",
        "parent_types": ["basic-relationship", "stix-ref-relationship"],
        "relationship_type": "object",
    }

    stix_helper.generate_export(raw_ref_relationship, stix_version=STIX_VERSION_2_0)

    stix_helper.opencti.stix_core_relationship.to_stix.assert_not_called()
    stix_helper.opencti.stix_sighting_relationship.to_stix.assert_not_called()
    stix_helper.opencti.stix_core_object.to_stix.assert_not_called()


def test_prepare_export_stix_2_0_legacy_relationship_payload_stays_legacy(
    stix_helper,
):
    """A legacy payload carries its relationship type (`uses`) as `type`."""
    _readable_objects(stix_helper, {"internal-intrusion-set", "internal-tool"})
    legacy_payload = stix_helper.generate_export(_raw_relationship())

    result = stix_helper.prepare_export(
        legacy_payload, access_filter=_ACCESS_FILTER, stix_version=STIX_VERSION_2_0
    )

    # The legacy branch reads the nested refs once, with the access filter.
    stix_helper.opencti.stix_nested_ref_relationship.list.assert_called_once_with(
        fromId="internal-relationship", filters=_ACCESS_FILTER
    )
    assert result[0]["type"] == "relationship"
    assert result[0]["spec_version"] == "2.1"


def test_export_list_stix_2_0_relationships(stix_helper):
    """List exports route the listed relationships to the backend."""
    stix_helper.opencti.stix_core_relationship.list.return_value = [_raw_relationship()]
    stix_helper.opencti.stix_core_relationship.to_stix.return_value = (
        _backend_relationship_payload()
    )
    _readable_objects(stix_helper, {"internal-intrusion-set", "internal-tool"})

    bundle = stix_helper.export_list(
        "stix-core-relationship", stix_version=STIX_VERSION_2_0
    )

    assert [obj["id"] for obj in bundle["objects"]] == [RELATIONSHIP_ID]
    relationship = bundle["objects"][0]
    assert relationship["spec_version"] == "2.0"
    assert relationship["source_ref"] == INTRUSION_SET_ID
    assert relationship["target_ref"] == TOOL_ID


def test_prepare_export_stix_2_0_sighting(stix_helper):
    """Read from ``stixSightingRelationship``, refs rebuilt, count kept."""
    stix_helper.opencti.stix_sighting_relationship.to_stix.return_value = (
        _backend_sighting_payload()
    )
    _readable_objects(stix_helper, {"internal-intrusion-set", "internal-organization"})

    prepared = stix_helper.generate_export(
        _raw_sighting(), stix_version=STIX_VERSION_2_0
    )
    stix_helper.opencti.stix_sighting_relationship.to_stix.assert_called_once_with(
        id="internal-sighting", version=STIX_VERSION_2_0
    )
    assert "sighting_of_ref" not in prepared
    assert "where_sighted_refs" not in prepared
    result = stix_helper.prepare_export(prepared, stix_version=STIX_VERSION_2_0)

    assert [obj["id"] for obj in result] == [MARKING_ID, SIGHTING_ID]
    # Recognized as a backend payload: its marking is STIX 2.0 too.
    assert result[0]["spec_version"] == "2.0"
    sighting = result[1]
    assert sighting["type"] == "sighting"
    assert sighting["count"] == 3
    assert "attribute_count" not in sighting
    assert sighting["x_opencti_negative"] is True
    assert sighting["sighting_of_ref"] == INTRUSION_SET_ID
    assert sighting["where_sighted_refs"] == [ORGANIZATION_ID]
    assert "from" not in sighting


def test_prepare_export_stix_2_0_relationship_full_mode_reads_typed_endpoints(
    stix_helper,
):
    """The endpoints are read with their own reader, not as plain SDOs."""
    stix_helper.opencti.stix_core_relationship.to_stix.return_value = (
        _backend_relationship_payload()
    )
    stix_helper.opencti.stix_core_relationship.list.return_value = []
    stix_helper.opencti.stix_sighting_relationship.list.return_value = []
    _readable_objects(stix_helper, {"internal-intrusion-set", "internal-tool"})
    prepared = stix_helper.generate_export(
        _raw_relationship(), stix_version=STIX_VERSION_2_0
    )

    with patch.object(
        stix_helper, "get_reader", return_value=lambda **_: None
    ) as get_reader:
        stix_helper.prepare_export(prepared, mode="full", stix_version=STIX_VERSION_2_0)

    read_types = [read_call.args[0] for read_call in get_reader.call_args_list]
    assert read_types[:2] == ["Intrusion-Set", "Tool"]


@pytest.mark.parametrize(
    "client_name, field",
    [
        ("stix_core_relationship", "stixCoreRelationship"),
        ("stix_sighting_relationship", "stixSightingRelationship"),
        ("marking_definition", "markingDefinition"),
    ],
)
def test_sub_client_to_stix_parses_backend_payload(client_name, field):
    client = _fake_client()
    backend_payload = _backend_relationship_payload()
    with patch.object(
        client,
        "query",
        return_value={"data": {field: {"toStix": json.dumps(backend_payload)}}},
    ) as query:
        result = getattr(client, client_name).to_stix(
            id="internal-relationship", version=STIX_VERSION_2_0
        )

    assert result == backend_payload
    assert f"{field}(id: $id)" in query.call_args.args[0]
    assert query.call_args.args[1] == {
        "id": "internal-relationship",
        "version": STIX_VERSION_2_0,
    }


def test_query_to_stix_returns_none_on_empty_payload():
    """The backend returns an empty string when it cannot load the object."""
    client = _fake_client()
    with patch.object(
        client,
        "query",
        return_value={"data": {"stixCoreRelationship": {"toStix": ""}}},
    ):
        assert (
            client.stix_core_relationship.to_stix(
                id="internal-relationship", version=STIX_VERSION_2_0
            )
            is None
        )


@pytest.mark.parametrize(
    "client_name, field",
    [
        ("stix_core_relationship", "stixCoreRelationship"),
        ("stix_sighting_relationship", "stixSightingRelationship"),
        ("marking_definition", "markingDefinition"),
    ],
)
def test_sub_client_to_stix_returns_none_when_not_found(client_name, field):
    client = _fake_client()
    with patch.object(client, "query", return_value={"data": {field: None}}):
        assert getattr(client, client_name).to_stix(id="internal-relationship") is None


# --- StixCoreObject.to_stix -------------------------------------------------


def test_stix_core_object_to_stix_parses_backend_payload():
    client = _fake_client()
    backend_payload = _backend_malware_payload()
    with patch.object(
        client,
        "query",
        return_value={
            "data": {"stixCoreObject": {"toStix": json.dumps(backend_payload)}}
        },
    ) as query:
        result = client.stix_core_object.to_stix(
            id=MALWARE_INTERNAL_ID, version=STIX_VERSION_2_0
        )

    assert result == backend_payload
    assert query.call_args.args[1] == {
        "id": MALWARE_INTERNAL_ID,
        "version": STIX_VERSION_2_0,
    }


def test_stix_core_object_to_stix_returns_none_when_not_found():
    client = _fake_client()
    with patch.object(client, "query", return_value={"data": {"stixCoreObject": None}}):
        assert client.stix_core_object.to_stix(id=MALWARE_INTERNAL_ID) is None


def test_stix_core_object_to_stix_raises_on_invalid_json():
    client = _fake_client()
    with patch.object(
        client,
        "query",
        return_value={"data": {"stixCoreObject": {"toStix": "{not-valid-json"}}},
    ):
        with pytest.raises(json.JSONDecodeError):
            client.stix_core_object.to_stix(id=MALWARE_INTERNAL_ID)


def _nested_refs_page(target_ids, has_next_page, end_cursor=None):
    return {
        "data": {
            "stixNestedRefRelationships": {
                "edges": [
                    {"node": {"id": target_id, "to": {"standard_id": target_id}}}
                    for target_id in target_ids
                ],
                "pageInfo": {
                    "startCursor": None,
                    "endCursor": end_cursor,
                    "hasNextPage": has_next_page,
                    "hasPreviousPage": False,
                    "globalCount": 2,
                },
            }
        }
    }


def test_stix_nested_ref_relationship_list_get_all_follows_pages():
    client = _fake_client()
    pages = [
        _nested_refs_page(["file--1"], has_next_page=True, end_cursor="cursor-1"),
        _nested_refs_page(["file--2"], has_next_page=False),
    ]
    with patch.object(client, "query", side_effect=pages) as query:
        result = client.stix_nested_ref_relationship.list(
            fromId=MALWARE_INTERNAL_ID, getAll=True
        )

    assert [ref["to"]["standard_id"] for ref in result] == ["file--1", "file--2"]
    assert [call.args[1]["after"] for call in query.call_args_list] == [
        None,
        "cursor-1",
    ]


def test_stix_nested_ref_relationship_list_without_get_all_reads_one_page():
    client = _fake_client()
    page = _nested_refs_page(["file--1"], has_next_page=True, end_cursor="cursor-1")
    with patch.object(client, "query", return_value=page) as query:
        result = client.stix_nested_ref_relationship.list(fromId=MALWARE_INTERNAL_ID)

    assert [ref["to"]["standard_id"] for ref in result] == ["file--1"]
    query.assert_called_once()


# --- Language and security coverage -----------------------------------------

SECURITY_COVERAGE_ID = "security-coverage--66666666-6666-6666-6666-666666666666"
SECURITY_COVERAGE_RESULT_ID = (
    "security-coverage-result--77777777-7777-7777-7777-777777777777"
)
COVERED_ID = "intrusion-set--88888888-8888-8888-8888-888888888888"


def _raw_security_coverage():
    """Raw GraphQL Security-Coverage, as returned by its reader."""
    return {
        "id": "internal-security-coverage",
        "standard_id": SECURITY_COVERAGE_ID,
        "entity_type": "Security-Coverage",
        "parent_types": ["Stix-Domain-Object"],
        "spec_version": "2.1",
        "name": "Coverage",
        "objectCovered": {"__typename": "IntrusionSet", "id": "internal-covered"},
        "results": [{"id": "internal-result"}],
        "objectMarking": [],
        "objectMarkingIds": [],
    }


def _backend_security_coverage_payload():
    """STIX 2.0 Security-Coverage as produced by its backend converter."""
    return {
        "id": SECURITY_COVERAGE_ID,
        "type": "security-coverage",
        "spec_version": "2.0",
        "name": "Coverage",
        "covered_ref": COVERED_ID,
        "x_opencti_id": "internal-security-coverage",
        "x_opencti_type": "Security-Coverage",
    }


def _raw_security_coverage_result():
    """Raw GraphQL Security-Coverage-Result, as returned by its reader."""
    return {
        "id": "internal-result",
        "standard_id": SECURITY_COVERAGE_RESULT_ID,
        "entity_type": "Security-Coverage-Result",
        "parent_types": ["Stix-Domain-Object"],
        "spec_version": "2.1",
        "name": "Result",
        "resultOf": {"id": "internal-security-coverage"},
        "objectMarking": [],
        "objectMarkingIds": [],
    }


def _backend_security_coverage_result_payload():
    """STIX 2.0 Security-Coverage-Result as produced by its backend converter."""
    return {
        "id": SECURITY_COVERAGE_RESULT_ID,
        "type": "security-coverage-result",
        "spec_version": "2.0",
        "name": "Result",
        "coverage": [{"name": "DETECTION", "score": 80}],
        "result_of_ref": SECURITY_COVERAGE_ID,
        "x_opencti_id": "internal-result",
        "x_opencti_type": "Security-Coverage-Result",
    }


def test_generate_export_stix_2_0_language_uses_backend(stix_helper):
    stix_helper.opencti.stix_core_object.to_stix.return_value = {
        "id": "language--99999999-9999-9999-9999-999999999999",
        "type": "language",
        "spec_version": "2.0",
        "name": "French",
        "x_opencti_id": "internal-language",
        "x_opencti_type": "Language",
    }
    entity = _raw_graphql_entity()
    entity.update(id="internal-language", entity_type="Language", name="French")

    result = stix_helper.generate_export(entity, stix_version=STIX_VERSION_2_0)

    stix_helper.opencti.stix_core_object.to_stix.assert_called_once_with(
        id="internal-language", version=STIX_VERSION_2_0
    )
    assert result["type"] == "language"
    assert result["spec_version"] == "2.0"


@pytest.mark.parametrize(
    "raw_entity, backend_payload, raw_key",
    [
        (_raw_security_coverage, _backend_security_coverage_payload, "results"),
        (
            _raw_security_coverage_result,
            _backend_security_coverage_result_payload,
            "resultOf",
        ),
    ],
)
def test_stix_2_0_security_coverage_keeps_raw_neighbours_out_of_export(
    stix_helper, raw_entity, backend_payload, raw_key
):
    """The raw neighbours are kept for the full mode, never exported."""
    stix_helper.opencti.stix_core_object.to_stix.return_value = backend_payload()

    prepared = stix_helper.generate_export(raw_entity(), stix_version=STIX_VERSION_2_0)
    assert prepared[raw_key] == raw_entity()[raw_key]
    result = stix_helper.prepare_export(prepared, stix_version=STIX_VERSION_2_0)

    exported = next(obj for obj in result if obj["spec_version"] == "2.0")
    assert raw_key not in exported


@pytest.mark.parametrize(
    "raw_entity, backend_payload, typed_neighbour, generic_ref",
    [
        (
            _raw_security_coverage,
            _backend_security_coverage_payload,
            ("internal-result", "Security-Coverage-Result"),
            COVERED_ID,
        ),
        (
            _raw_security_coverage_result,
            _backend_security_coverage_result_payload,
            ("internal-security-coverage", "Security-Coverage"),
            SECURITY_COVERAGE_ID,
        ),
    ],
)
def test_prepare_export_stix_2_0_security_coverage_full_mode_reads_typed_neighbours(
    stix_helper, raw_entity, backend_payload, typed_neighbour, generic_ref
):
    """The results and the coverage are read with their own reader first.

    The other refs (the covered object) are read as plain SDOs, as in legacy.
    """
    stix_helper.opencti.stix_core_object.to_stix.return_value = backend_payload()
    stix_helper.opencti.stix_core_relationship.list.return_value = []
    stix_helper.opencti.stix_sighting_relationship.list.return_value = []
    prepared = stix_helper.generate_export(raw_entity(), stix_version=STIX_VERSION_2_0)

    readers = []

    def get_reader(entity_type):
        def read(filters):
            readers.append((entity_type, filters["filters"][0]["values"]))

        return read

    with patch.object(stix_helper, "get_reader", side_effect=get_reader):
        stix_helper.prepare_export(prepared, mode="full", stix_version=STIX_VERSION_2_0)

    neighbour_id, neighbour_type = typed_neighbour
    assert readers[0] == (neighbour_type, [neighbour_id])
    assert ("Stix-Domain-Object", [generic_ref]) in readers[1:]


@pytest.mark.parametrize("allowed", [True, False])
def test_prepare_export_stix_2_0_security_coverage_covered_ref_follows_access_filter(
    stix_helper, allowed
):
    """The covered object is a nested ref `object-covered`, exported as `covered_ref`."""
    stix_helper.opencti.stix_core_object.to_stix.return_value = (
        _backend_security_coverage_payload()
    )
    covered_ref = {
        "relationship_type": "object-covered",
        "to": {"standard_id": COVERED_ID},
    }

    def list_nested_refs(**kwargs):
        return [covered_ref] if allowed or not kwargs.get("filters") else []

    stix_helper.opencti.stix_nested_ref_relationship.list.side_effect = list_nested_refs
    prepared = stix_helper.generate_export(
        _raw_security_coverage(), stix_version=STIX_VERSION_2_0
    )

    result = stix_helper.prepare_export(
        prepared, access_filter=ACCESS_FILTER, stix_version=STIX_VERSION_2_0
    )

    coverage = next(obj for obj in result if obj["type"] == "security-coverage")
    assert coverage.get("covered_ref") == (COVERED_ID if allowed else None)
    assert "object_covered_ref" not in coverage
