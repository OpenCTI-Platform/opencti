import datetime

import pytest

from pycti import OpenCTIApiClient
from pycti.utils.opencti_stix2 import OpenCTIStix2


@pytest.fixture
def opencti_stix2(api_client):
    return OpenCTIStix2(api_client)


@pytest.fixture
def opencti_stix2_no_server():
    client = OpenCTIApiClient(
        "http://localhost:4000",
        "test-token",
        ssl_verify=False,
        perform_health_check=False,
    )
    yield OpenCTIStix2(client)
    client.session.close()


def export_entity(opencti_stix2, monkeypatch, entity):
    monkeypatch.setattr(
        opencti_stix2,
        "get_reader",
        lambda _entity_type: lambda **_kwargs: entity,
    )
    monkeypatch.setattr(
        opencti_stix2.opencti.stix_nested_ref_relationship,
        "list",
        lambda **_kwargs: [],
    )

    return opencti_stix2.get_stix_bundle_or_object_from_entity_id(
        entity_type=entity["entity_type"],
        entity_id=entity["id"],
    )


def test_export_empty_report_preserves_object_refs(
    opencti_stix2_no_server: OpenCTIStix2, monkeypatch
):
    report = {
        "id": "internal-report-id",
        "standard_id": "report--11111111-1111-4111-8111-111111111111",
        "entity_type": "Report",
        "parent_types": ["Stix-Domain-Object", "Stix-Core-Object"],
        "objects": [],
        "objectsIds": [],
    }

    bundle = export_entity(opencti_stix2_no_server, monkeypatch, report)

    assert bundle["objects"][0]["object_refs"] == []


@pytest.mark.parametrize(
    "entity_type,standard_id",
    [
        ("Note", "note--11111111-1111-4111-8111-111111111111"),
        ("Opinion", "opinion--11111111-1111-4111-8111-111111111111"),
        ("Observed-Data", "observed-data--11111111-1111-4111-8111-111111111111"),
        ("Grouping", "grouping--11111111-1111-4111-8111-111111111111"),
        ("Case-Incident", "case-incident--11111111-1111-4111-8111-111111111111"),
        ("Case-Rfi", "case-rfi--11111111-1111-4111-8111-111111111111"),
        ("Case-Rft", "case-rft--11111111-1111-4111-8111-111111111111"),
        ("Feedback", "feedback--11111111-1111-4111-8111-111111111111"),
        ("Task", "task--11111111-1111-4111-8111-111111111111"),
    ],
)
def test_export_empty_container_preserves_object_refs(
    opencti_stix2_no_server: OpenCTIStix2, monkeypatch, entity_type, standard_id
):
    container = {
        "id": "internal-container-id",
        "standard_id": standard_id,
        "entity_type": entity_type,
        "parent_types": ["Stix-Domain-Object", "Stix-Core-Object"],
        "objects": [],
        "objectsIds": [],
    }

    bundle = export_entity(opencti_stix2_no_server, monkeypatch, container)

    assert bundle["objects"][0]["object_refs"] == []


def test_export_populated_report_preserves_object_refs(
    opencti_stix2_no_server: OpenCTIStix2, monkeypatch
):
    object_standard_id = "indicator--22222222-2222-4222-8222-222222222222"
    report = {
        "id": "internal-report-id",
        "standard_id": "report--11111111-1111-4111-8111-111111111111",
        "entity_type": "Report",
        "parent_types": ["Stix-Domain-Object", "Stix-Core-Object"],
        "objects": [
            {
                "id": "internal-indicator-id",
                "standard_id": object_standard_id,
                "entity_type": "Indicator",
                "parent_types": ["Stix-Domain-Object", "Stix-Core-Object"],
            }
        ],
        "objectsIds": ["internal-indicator-id"],
    }

    bundle = export_entity(opencti_stix2_no_server, monkeypatch, report)

    assert bundle["objects"][0]["object_refs"] == [object_standard_id]


def test_export_non_container_does_not_add_object_refs(
    opencti_stix2_no_server: OpenCTIStix2, monkeypatch
):
    indicator = {
        "id": "internal-indicator-id",
        "standard_id": "indicator--22222222-2222-4222-8222-222222222222",
        "entity_type": "Indicator",
        "parent_types": ["Stix-Domain-Object", "Stix-Core-Object"],
    }

    bundle = export_entity(opencti_stix2_no_server, monkeypatch, indicator)

    assert "object_refs" not in bundle["objects"][0]


def test_unknown_type(opencti_stix2: OpenCTIStix2, caplog):
    opencti_stix2.unknown_type({"type": "foo"})
    for record in caplog.records:
        assert record.levelname == "ERROR"
    assert "Unknown object type, doing nothing..." in caplog.text


def test_convert_markdown(opencti_stix2: OpenCTIStix2):
    # Matched pair is converted to backticks
    result = opencti_stix2.convert_markdown(
        " my <code> is very </special> </code> to me"
    )
    assert " my ` is very </special> ` to me" == result


def test_convert_markdown_multiple_pairs(opencti_stix2: OpenCTIStix2):
    # Multiple matched pairs are all converted
    result = opencti_stix2.convert_markdown("<code>foo</code> and <code>bar</code>")
    assert "`foo` and `bar`" == result


def test_convert_markdown_typo(opencti_stix2: OpenCTIStix2):
    # Malformed opening tag (<code missing closing >) means no valid pair exists; nothing should be replaced
    text = " my <code is very </special> </code> to me"
    result = opencti_stix2.convert_markdown(text)
    assert text == result


def test_convert_markdown_literal_code_tag(opencti_stix2: OpenCTIStix2):
    # A lone <code> without a matching </code> is literal content and must not be altered
    text = 'Run python3 -c "<code>" and pass it to subprocess.run(..., shell=True)'
    result = opencti_stix2.convert_markdown(text)
    assert text == result


def test_convert_markdown_mixed_matched_and_lone(opencti_stix2: OpenCTIStix2):
    # A matched pair is converted, but a trailing lone <code> is left untouched
    result = opencti_stix2.convert_markdown("<code>foo</code> and <code>")
    assert "`foo` and <code>" == result


def test_format_date_with_tz(opencti_stix2: OpenCTIStix2):
    # Test all 4 format_date cases with timestamp + timezone
    my_datetime = datetime.datetime(
        2021, 3, 5, 13, 31, 19, 42621, tzinfo=datetime.timezone.utc
    )
    my_datetime_str = my_datetime.isoformat(timespec="milliseconds").replace(
        "+00:00", "Z"
    )
    assert my_datetime_str == opencti_stix2.format_date(my_datetime)
    my_date = my_datetime.date()
    my_date_str = "2021-03-05T00:00:00.000Z"
    assert my_date_str == opencti_stix2.format_date(my_date)
    assert my_datetime_str == opencti_stix2.format_date(my_datetime_str)
    assert (
        str(
            datetime.datetime.now(tz=datetime.timezone.utc)
            .isoformat(timespec="seconds")
            .replace("+00:00", "")
        )
        in opencti_stix2.format_date()
    )
    with pytest.raises(ValueError):
        opencti_stix2.format_date("No time")

    # Test all 4 format_date cases with timestamp w/o timezone
    my_datetime = datetime.datetime(2021, 3, 5, 13, 31, 19, 42621)
    my_datetime_str = (
        my_datetime.replace(tzinfo=datetime.timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )
    assert my_datetime_str == opencti_stix2.format_date(my_datetime)
    my_date = my_datetime.date()
    my_date_str = "2021-03-05T00:00:00.000Z"
    assert my_date_str == opencti_stix2.format_date(my_date)
    assert my_datetime_str == opencti_stix2.format_date(my_datetime_str)

    # Test the behavior of format_date() when called without arguments.
    # Since it relies on the current time, avoid flaky results by comparing only up to the seconds, using dates generated immediately before and after the function call.
    my_now_date_1 = (
        datetime.datetime.now(tz=datetime.timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "")
    )
    stix_now_date = opencti_stix2.format_date()
    my_now_date_2 = (
        datetime.datetime.now(tz=datetime.timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "")
    )
    assert (str(my_now_date_1) in stix_now_date) or (
        str(my_now_date_2) in stix_now_date
    )

    with pytest.raises(ValueError):
        opencti_stix2.format_date("No time")


def test_filter_objects(opencti_stix2: OpenCTIStix2):
    objects = [{"id": "123"}, {"id": "124"}, {"id": "125"}, {"id": "126"}]
    result = opencti_stix2.filter_objects(["123", "124", "126"], objects)
    assert len(result) == 1
    assert "126" not in result


def test_pick_aliases(opencti_stix2: OpenCTIStix2) -> None:
    stix_object = {}
    assert opencti_stix2.pick_aliases(stix_object) is None
    stix_object["aliases"] = "alias"
    assert opencti_stix2.pick_aliases(stix_object) == "alias"
    stix_object["x_amitt_aliases"] = "amitt_alias"
    assert opencti_stix2.pick_aliases(stix_object) == "amitt_alias"
    stix_object["x_mitre_aliases"] = "mitre_alias"
    assert opencti_stix2.pick_aliases(stix_object) == "mitre_alias"
    stix_object["x_opencti_aliases"] = "opencti_alias"
    assert opencti_stix2.pick_aliases(stix_object) == "opencti_alias"


def test_import_bundle_from_file(opencti_stix2: OpenCTIStix2, caplog) -> None:
    opencti_stix2.import_bundle_from_file("foo.txt")
    for record in caplog.records:
        assert record.levelname == "ERROR"
    assert "The bundle file does not exist" in caplog.text


def test_extract_embedded_storage_path_ignores_query_string(
    opencti_stix2: OpenCTIStix2,
):
    uri = "https://remote.example/download?next=/storage/get/embedded/Note/internal-note-id/a.png"

    result = opencti_stix2._extract_embedded_storage_path(uri)

    assert result is None


def test_extract_embedded_storage_path_ignores_fragment(opencti_stix2: OpenCTIStix2):
    uri = "https://remote.example/download#/storage/view/embedded/Note/internal-note-id/a.png"

    result = opencti_stix2._extract_embedded_storage_path(uri)

    assert result is None


def test_extract_embedded_storage_path_from_relative_embedded_path_with_context(
    opencti_stix2: OpenCTIStix2,
):
    uri = "embedded/upload_image_example.png"

    result = opencti_stix2._extract_embedded_storage_path(
        uri,
        entity_type="Report",
        entity_id="internal-report-id",
    )

    assert result == "embedded/Report/internal-report-id/upload_image_example.png"


def test_prepare_export_rewrites_relative_embedded_markdown_image_uri(
    opencti_stix2: OpenCTIStix2, monkeypatch
):
    monkeypatch.setattr(
        opencti_stix2.opencti.stix_nested_ref_relationship,
        "list",
        lambda **kwargs: [],
    )

    fetch_calls = []

    def fake_fetch(url, binary=False, serialize=False):
        fetch_calls.append((url, binary, serialize))
        return "Zm9v"

    monkeypatch.setattr(opencti_stix2.opencti, "fetch_opencti_file", fake_fetch)

    entity = {
        "id": "internal-report-id-embedded",
        "type": "report",
        "entity_type": "Report",
        "x_opencti_id": "internal-report-id-embedded",
        "description": "desc ![img](embedded/upload_image_example.png)",
    }

    result = opencti_stix2.prepare_export(entity=entity, mode="simple")

    assert len(result) == 1
    assert "data:image/png;base64,Zm9v" in result[0]["description"]
    assert len(fetch_calls) == 1
    assert fetch_calls[0][0].endswith(
        "/storage/get/embedded/Report/internal-report-id-embedded/upload_image_example.png"
    )
    assert fetch_calls[0][1] is True
    assert fetch_calls[0][2] is True


def test_bundle_level_rewrite_rewrites_relative_embedded_markdown_image_uri(
    opencti_stix2: OpenCTIStix2, monkeypatch
):
    fetch_calls = []

    def fake_fetch(url, binary=False, serialize=False):
        fetch_calls.append((url, binary, serialize))
        return "Zm9v"

    monkeypatch.setattr(opencti_stix2.opencti, "fetch_opencti_file", fake_fetch)

    bundle = {
        "type": "bundle",
        "id": "bundle--11111111-1111-4111-8111-111111111111",
        "objects": [
            {
                "type": "report",
                "id": "report--392ef26a-4496-50ae-9828-4c3c72328245",
                "x_opencti_type": "Report",
                "x_opencti_id": "bf8359d6-030a-43b3-9fe2-1ba678ecb3ed",
                "description": "![upload_image_example.png](embedded/upload_image_example.png)",
            }
        ],
    }

    opencti_stix2._rewrite_embedded_image_uris_in_bundle_for_export(bundle)

    description = bundle["objects"][0]["description"]
    assert "data:image/png;base64,Zm9v" in description
    assert len(fetch_calls) == 1
    assert fetch_calls[0][0].endswith(
        "/storage/get/embedded/Report/bf8359d6-030a-43b3-9fe2-1ba678ecb3ed/upload_image_example.png"
    )
    assert fetch_calls[0][1] is True
    assert fetch_calls[0][2] is True


def test_import_observable_passes_embedded_flags_to_create(
    opencti_stix2: OpenCTIStix2, monkeypatch
):
    monkeypatch.setattr(
        opencti_stix2,
        "extract_embedded_relationships",
        lambda stix_object, types=None: {
            "created_by": None,
            "object_marking": None,
            "object_label": None,
            "open_vocabs": {},
            "granted_refs": [],
            "kill_chain_phases": [],
            "object_refs": [],
            "external_references": [],
            "reports": {},
            "sample_refs": [],
        },
    )
    monkeypatch.setattr(
        opencti_stix2.opencti,
        "file",
        lambda name, data, mime_type: {
            "name": name,
            "data": data,
            "mime_type": mime_type,
        },
    )

    captured_kwargs = {}

    def fake_create(**kwargs):
        captured_kwargs.update(kwargs)
        return {"id": "observable--1", "entity_type": "Stix-Cyber-Observable"}

    monkeypatch.setattr(
        opencti_stix2.opencti.stix_cyber_observable,
        "create",
        fake_create,
    )

    stix_object = {
        "id": "ipv4-addr--11111111-1111-4111-8111-111111111111",
        "type": "ipv4-addr",
        "value": "1.2.3.4",
        "x_opencti_files": [
            {
                "name": "img.png",
                "data": "Zm9v",
                "mime_type": "image/png",
                "embedded": True,
            }
        ],
    }

    opencti_stix2.import_observable(stix_object, update=False)

    assert captured_kwargs.get("embedded") == [True]


def test_prepare_export_prefers_x_opencti_type_for_relative_embedded_markdown_image_uri(
    opencti_stix2: OpenCTIStix2, monkeypatch
):
    monkeypatch.setattr(
        opencti_stix2.opencti.stix_nested_ref_relationship,
        "list",
        lambda **kwargs: [],
    )

    fetch_calls = []

    def fake_fetch(url, binary=False, serialize=False):
        fetch_calls.append((url, binary, serialize))
        return "Zm9v"

    monkeypatch.setattr(opencti_stix2.opencti, "fetch_opencti_file", fake_fetch)

    entity = {
        "id": "internal-report-id-embedded",
        "type": "report",
        "entity_type": "Note",
        "x_opencti_type": "Report",
        "x_opencti_id": "internal-report-id-embedded",
        "description": "desc ![img](embedded/upload_image_example.png)",
    }

    result = opencti_stix2.prepare_export(entity=entity, mode="simple")

    assert len(result) == 1
    assert "data:image/png;base64,Zm9v" in result[0]["description"]
    assert len(fetch_calls) == 1
    assert fetch_calls[0][0].endswith(
        "/storage/get/embedded/Report/internal-report-id-embedded/upload_image_example.png"
    )
    assert fetch_calls[0][1] is True
    assert fetch_calls[0][2] is True


def test_extract_embedded_relationships_resolves_open_vocab_by_entity_type(
    opencti_stix2: OpenCTIStix2, monkeypatch
):
    def fake_query(_query):
        return {
            "data": {
                "vocabularyCategories": [
                    {
                        "key": "threat_actor_group_role_ov",
                        "entity_types": ["Threat-Actor-Group"],
                        "fields": [
                            {"key": "roles", "required": False, "multiple": True}
                        ],
                    },
                    {
                        "key": "threat_actor_individual_role_ov",
                        "entity_types": ["Threat-Actor-Individual"],
                        "fields": [
                            {"key": "roles", "required": False, "multiple": True}
                        ],
                    },
                ]
            }
        }

    monkeypatch.setattr(opencti_stix2.opencti, "query", fake_query)

    resolved_categories = []

    def fake_read_or_create_unchecked_with_cache(vocab, cache, field):
        resolved_categories.append(field["category"])
        if field["category"] == "threat_actor_group_role_ov":
            return {"name": vocab}
        return None

    monkeypatch.setattr(
        opencti_stix2.opencti.vocabulary,
        "read_or_create_unchecked_with_cache",
        fake_read_or_create_unchecked_with_cache,
    )

    stix_object = {
        "id": "threat-actor--11111111-1111-4111-8111-111111111111",
        "type": "threat-actor",
        "x_opencti_type": "Threat-Actor-Group",
        "name": "TA_20250505",
        "roles": ["agent", "independent"],
    }

    embedded = opencti_stix2.extract_embedded_relationships(stix_object)

    assert embedded["open_vocabs"]["roles"] == ["agent", "independent"]
    assert resolved_categories == [
        "threat_actor_group_role_ov",
        "threat_actor_group_role_ov",
    ]


def test_extract_embedded_relationships_resolves_open_vocab_with_lowercase_entity_type(
    opencti_stix2: OpenCTIStix2, monkeypatch
):
    def fake_query(_query):
        return {
            "data": {
                "vocabularyCategories": [
                    {
                        "key": "threat_actor_group_role_ov",
                        "entity_types": ["Threat-Actor-Group"],
                        "fields": [
                            {"key": "roles", "required": False, "multiple": True}
                        ],
                    },
                ]
            }
        }

    monkeypatch.setattr(opencti_stix2.opencti, "query", fake_query)

    monkeypatch.setattr(
        opencti_stix2.opencti.vocabulary,
        "read_or_create_unchecked_with_cache",
        lambda vocab, cache, field: {"name": vocab},
    )

    stix_object = {
        "id": "threat-actor--11111111-1111-4111-8111-111111111111",
        "type": "threat-actor",
        "x_opencti_type": "threat-actor-group",
        "name": "TA_20250505",
        "roles": ["agent", "independent"],
    }

    embedded = opencti_stix2.extract_embedded_relationships(stix_object)

    assert embedded["open_vocabs"]["roles"] == ["agent", "independent"]


def test_prepare_export_does_not_rewrite_markdown_image_uri_in_descriptions_list(
    opencti_stix2: OpenCTIStix2, monkeypatch
):
    monkeypatch.setattr(
        opencti_stix2.opencti.stix_nested_ref_relationship,
        "list",
        lambda **kwargs: [],
    )

    fetch_calls = []

    def fake_fetch(url, binary=False, serialize=False):
        fetch_calls.append((url, binary, serialize))
        return "Zm9v"

    monkeypatch.setattr(opencti_stix2.opencti, "fetch_opencti_file", fake_fetch)

    entity = {
        "id": "report--66666666-6666-4666-8666-666666666666",
        "type": "report",
        "x_opencti_id": "internal-report-id-6",
        "descriptions": [
            "first ![img](/storage/view/embedded/Report/internal-report-id-6/a.png)",
            "second no image",
        ],
    }

    result = opencti_stix2.prepare_export(entity=entity, mode="simple")

    assert len(result) == 1
    assert (
        result[0]["descriptions"][0]
        == "first ![img](/storage/view/embedded/Report/internal-report-id-6/a.png)"
    )
    assert result[0]["descriptions"][1] == "second no image"
    assert len(fetch_calls) == 0


def test_prepare_export_does_not_corrupt_malformed_markdown_image_syntax(
    opencti_stix2: OpenCTIStix2, monkeypatch
):
    monkeypatch.setattr(
        opencti_stix2.opencti.stix_nested_ref_relationship,
        "list",
        lambda **kwargs: [],
    )

    # Intentionally malformed markdown image (missing ] before the URL destination).
    malformed = (
        "![02 osint vulnerability triage queue "
        "(/storage/get/embedded/Report/internal-report-id/markdown-image-abc.pngTkSuQmCC)"
    )

    entity = {
        "id": "report--22222222-2222-4222-8222-222222222222",
        "type": "report",
        "x_opencti_id": "internal-report-id",
        "description": malformed,
    }

    result = opencti_stix2.prepare_export(entity=entity, mode="simple")

    assert len(result) == 1
    assert result[0]["description"] == malformed


def test_prepare_export_keeps_non_embedded_markdown_image_uri(
    opencti_stix2: OpenCTIStix2, monkeypatch
):
    monkeypatch.setattr(
        opencti_stix2.opencti.stix_nested_ref_relationship,
        "list",
        lambda **kwargs: [],
    )

    fetch_calls = []

    def fake_fetch(url, binary=False, serialize=False):
        fetch_calls.append((url, binary, serialize))
        return "Zm9v"

    monkeypatch.setattr(opencti_stix2.opencti, "fetch_opencti_file", fake_fetch)

    entity = {
        "id": "note--22222222-2222-4222-8222-222222222222",
        "type": "note",
        "x_opencti_id": "internal-note-id-2",
        "description": "desc ![img](/storage/get/import/global/a.png)",
    }

    result = opencti_stix2.prepare_export(entity=entity, mode="simple")

    assert len(result) == 1
    assert result[0]["description"] == "desc ![img](/storage/get/import/global/a.png)"
    assert len(fetch_calls) == 0


def test_prepare_export_drops_restricted_created_by_ref(
    opencti_stix2_no_server: OpenCTIStix2, monkeypatch
):
    """When createdBy is a restricted placeholder (name and identity_class both
    forced to "Restricted" by the backend), the export must not set
    created_by_ref and must not include the placeholder identity in the
    bundle (see OpenCTI-Platform/opencti#18026)."""
    monkeypatch.setattr(
        opencti_stix2_no_server.opencti.stix_nested_ref_relationship,
        "list",
        lambda **kwargs: [],
    )

    entity = {
        "id": "report--44444444-4444-4444-8444-444444444444",
        "type": "report",
        "entity_type": "Report",
        "x_opencti_id": "internal-report-id-restricted",
        "createdBy": {
            "id": "internal-identity-id-restricted",
            "standard_id": "identity--55555555-5555-4555-8555-555555555555",
            "entity_type": "Organization",
            "parent_types": ["Stix-Domain-Object", "Identity"],
            "name": "Restricted",
            "identity_class": "Restricted",
        },
        "createdById": "internal-identity-id-restricted",
    }

    result = opencti_stix2_no_server.prepare_export(entity=entity, mode="simple")

    assert len(result) == 1
    assert "created_by_ref" not in result[0]
    assert not any(obj.get("type") == "identity" for obj in result)


def test_prepare_export_keeps_created_by_ref_for_real_identity(
    opencti_stix2_no_server: OpenCTIStix2, monkeypatch
):
    """Regression guard: a real (accessible) createdBy must still be exported
    and referenced normally."""
    monkeypatch.setattr(
        opencti_stix2_no_server.opencti.stix_nested_ref_relationship,
        "list",
        lambda **kwargs: [],
    )

    entity = {
        "id": "report--66666666-6666-4666-8666-666666666666",
        "type": "report",
        "entity_type": "Report",
        "x_opencti_id": "internal-report-id-real",
        "createdBy": {
            "id": "internal-identity-id-real",
            "standard_id": "identity--77777777-7777-4777-8777-777777777777",
            "entity_type": "Organization",
            "parent_types": ["Stix-Domain-Object", "Identity"],
            "name": "Acme Corp",
            "identity_class": "organization",
        },
        "createdById": "internal-identity-id-real",
    }

    result = opencti_stix2_no_server.prepare_export(entity=entity, mode="simple")

    assert len(result) == 2
    identity = next(obj for obj in result if obj["type"] == "identity")
    report = next(obj for obj in result if obj["type"] == "report")
    assert report["created_by_ref"] == identity["id"]
    assert identity["name"] == "Acme Corp"


def test_prepare_export_keeps_created_by_ref_for_identity_literally_named_restricted(
    opencti_stix2_no_server: OpenCTIStix2, monkeypatch
):
    """A real identity that happens to be named "Restricted" but has a real
    identity_class must not be mistaken for the platform's restricted
    placeholder."""
    monkeypatch.setattr(
        opencti_stix2_no_server.opencti.stix_nested_ref_relationship,
        "list",
        lambda **kwargs: [],
    )

    entity = {
        "id": "report--88888888-8888-4888-8888-888888888888",
        "type": "report",
        "entity_type": "Report",
        "x_opencti_id": "internal-report-id-named-restricted",
        "createdBy": {
            "id": "internal-identity-id-named-restricted",
            "standard_id": "identity--99999999-9999-4999-8999-999999999999",
            "entity_type": "Organization",
            "parent_types": ["Stix-Domain-Object", "Identity"],
            "name": "Restricted",
            "identity_class": "organization",
        },
        "createdById": "internal-identity-id-named-restricted",
    }

    result = opencti_stix2_no_server.prepare_export(entity=entity, mode="simple")

    assert len(result) == 2
    identity = next(obj for obj in result if obj["type"] == "identity")
    report = next(obj for obj in result if obj["type"] == "report")
    assert report["created_by_ref"] == identity["id"]


def test_generate_export_fetches_external_reference_files_by_id(
    opencti_stix2: OpenCTIStix2, monkeypatch
):
    """External reference importFiles must be fetched via fetch_opencti_file_by_id,
    passing the raw file id rather than a manually crafted storage URL."""
    fetch_by_id_calls = []

    def fake_fetch_by_id(file_id, binary=False, serialize=False):
        fetch_by_id_calls.append((file_id, binary, serialize))
        return "Zm9v"

    monkeypatch.setattr(
        opencti_stix2.opencti, "fetch_opencti_file_by_id", fake_fetch_by_id
    )

    entity = {
        "id": "internal-report-id-ext-ref",
        "standard_id": "report--33333333-3333-4333-8333-333333333333",
        "entity_type": "Report",
        "parent_types": ["Stix-Domain-Object"],
        "externalReferencesIds": ["ext-ref-id"],
        "externalReferences": [
            {
                "source_name": "acme-source",
                "description": "",
                "url": "https://example.com/report",
                "hash": "",
                "external_id": "",
                "importFiles": [
                    {
                        "id": "import/External-Reference/ext-ref-id/report.pdf",
                        "name": "report.pdf",
                        "metaData": {"mimetype": "application/pdf", "version": "v1"},
                    }
                ],
            }
        ],
    }

    result = opencti_stix2.generate_export(entity=entity)

    assert len(fetch_by_id_calls) == 1
    assert fetch_by_id_calls[0] == (
        "import/External-Reference/ext-ref-id/report.pdf",
        True,
        True,
    )
    x_opencti_files = result["external_references"][0]["x_opencti_files"]
    assert x_opencti_files == [
        {
            "name": "report.pdf",
            "data": "Zm9v",
            "mime_type": "application/pdf",
            "version": "v1",
        }
    ]


def test_prepare_export_fetches_artifact_payload_bin_by_id(
    opencti_stix2: OpenCTIStix2, monkeypatch
):
    """Artifact payload_bin must be fetched via fetch_opencti_file_by_id using the
    first importFiles entry's id, not a manually crafted storage URL."""
    monkeypatch.setattr(
        opencti_stix2.opencti.stix_nested_ref_relationship,
        "list",
        lambda **kwargs: [],
    )

    fetch_by_id_calls = []

    def fake_fetch_by_id(file_id, binary=False, serialize=False):
        fetch_by_id_calls.append((file_id, binary, serialize))
        return "Zm9v"

    monkeypatch.setattr(
        opencti_stix2.opencti, "fetch_opencti_file_by_id", fake_fetch_by_id
    )

    entity = {
        "id": "artifact--44444444-4444-4444-8444-444444444444",
        "type": "artifact",
        "x_opencti_id": "internal-artifact-id",
        "importFilesIds": ["import/Artifact/internal-artifact-id/sample.bin"],
        "importFiles": [
            {
                "id": "import/Artifact/internal-artifact-id/sample.bin",
                "name": "sample.bin",
                "metaData": {"mimetype": "application/octet-stream", "version": None},
            }
        ],
    }

    result = opencti_stix2.prepare_export(entity=entity, mode="simple")

    assert len(result) == 1
    assert result[0]["payload_bin"] == "Zm9v"
    # An artifact entity with importFiles goes through both the "Artifact"
    # (payload_bin) and generic "Files" (x_opencti_files) branches. Assert on
    # the fetched file id/flags rather than the exact call count, so this
    # test doesn't lock in that implementation detail.
    assert len(fetch_by_id_calls) >= 1
    for call in fetch_by_id_calls:
        assert call == ("import/Artifact/internal-artifact-id/sample.bin", True, True)


def test_prepare_export_fetches_generic_import_files_by_id(
    opencti_stix2: OpenCTIStix2, monkeypatch
):
    """Generic entity importFiles (x_opencti_files) must be fetched via
    fetch_opencti_file_by_id, not a manually crafted storage URL."""
    monkeypatch.setattr(
        opencti_stix2.opencti.stix_nested_ref_relationship,
        "list",
        lambda **kwargs: [],
    )

    fetch_by_id_calls = []

    def fake_fetch_by_id(file_id, binary=False, serialize=False):
        fetch_by_id_calls.append((file_id, binary, serialize))
        return "Zm9v"

    monkeypatch.setattr(
        opencti_stix2.opencti, "fetch_opencti_file_by_id", fake_fetch_by_id
    )

    entity = {
        "id": "intrusion-set--55555555-5555-4555-8555-555555555555",
        "type": "intrusion-set",
        "x_opencti_id": "internal-intrusion-set-id",
        "importFilesIds": ["import/Intrusion-Set/internal-intrusion-set-id/notes.txt"],
        "importFiles": [
            {
                "id": "import/Intrusion-Set/internal-intrusion-set-id/notes.txt",
                "name": "notes.txt",
                "metaData": {"mimetype": "text/plain", "version": "v2"},
            }
        ],
    }

    result = opencti_stix2.prepare_export(entity=entity, mode="simple")

    assert len(result) == 1
    x_opencti_files = result[0]["x_opencti_files"]
    assert len(x_opencti_files) == 1
    assert x_opencti_files[0]["name"] == "notes.txt"
    assert x_opencti_files[0]["data"] == "Zm9v"
    assert x_opencti_files[0]["mime_type"] == "text/plain"
    assert x_opencti_files[0]["version"] == "v2"
    assert fetch_by_id_calls == [
        ("import/Intrusion-Set/internal-intrusion-set-id/notes.txt", True, True)
    ]


def test_import_relationship_guesses_default_date_from_external_reference(
    opencti_stix2_no_server: OpenCTIStix2, monkeypatch
):
    stix2 = opencti_stix2_no_server
    stix2.mapping_cache_permanent["vocabularies_definition_fields"] = []
    default_dates = []

    def fake_import_from_stix2(**kwargs):
        default_dates.append(kwargs["defaultDate"])
        return None

    monkeypatch.setattr(
        stix2.opencti.stix_core_relationship,
        "import_from_stix2",
        fake_import_from_stix2,
    )

    for external_reference in (
        {"source_name": "Example Labs", "description": "first seen 1970-01-01"},
        {"source_name": "Example Labs report of January 20, 2021"},
    ):
        stix2.import_relationship(
            {
                "id": "relationship--66666666-6666-4666-8666-666666666666",
                "type": "relationship",
                "relationship_type": "uses",
                "source_ref": "malware--77777777-7777-4777-8777-777777777777",
                "target_ref": "attack-pattern--88888888-8888-4888-8888-888888888888",
                "external_references": [external_reference],
            }
        )

    assert default_dates == ["1970-01-01T00:00:00Z", "2021-01-20T00:00:00Z"]


def test_extract_embedded_relationships_dates_external_reference_reports(
    opencti_stix2_no_server: OpenCTIStix2, monkeypatch
):
    stix2 = opencti_stix2_no_server
    stix2.mapping_cache_permanent["vocabularies_definition_fields"] = []
    stix2.set_in_cache("marking_tlpclear", {"id": "marking-tlp-clear-id"})
    monkeypatch.setattr(
        stix2.opencti.external_reference,
        "create",
        lambda **kwargs: {"id": "external-reference-" + kwargs["url"]},
    )
    published_dates = {}

    def fake_report_create(**kwargs):
        published_dates[kwargs["name"]] = kwargs["published"]
        return {"id": kwargs["id"]}

    monkeypatch.setattr(stix2.opencti.report, "create", fake_report_create)

    embedded = stix2.extract_embedded_relationships(
        {
            "id": "malware--99999999-9999-4999-8999-999999999999",
            "type": "malware",
            "name": "Example malware",
            "external_references": [
                {
                    "source_name": "Example Labs blog",
                    "url": "https://labs.example/blog",
                    "description": "Deep dive, retrieved January 20, 2021",
                },
                {
                    "source_name": "Example Labs feed",
                    "url": "https://labs.example/feed",
                },
            ],
        },
        types=["external-reference-as-report"],
    )

    # A reference without a past date falls back to one second after the epoch, in
    # UTC whatever the worker time zone: the report id is derived from this date.
    assert published_dates == {
        "Example Labs blog": "2021-01-20T00:00:00Z",
        "Example Labs feed": "1970-01-01T00:00:01Z",
    }
    assert len(embedded["reports"]) == 2


STAGED_SYNC_FILE = {
    "name": "big.pdf",
    "uri": "/storage/get/import/Report/remote-id/big.pdf",
    "version": "2026-10-29T10:00:00.000Z",
    "mime_type": "application/pdf",
    "object_marking_refs": ["marking-definition--1"],
    "no_trigger_import": True,
    "x_opencti_storage_key": "sync/inflight/sync-id/0123456789abcdef0123456789abcdef/content",
}

EXPECTED_STAGED_FILE_REF = {
    "sync_id": "sync-id",
    "storage_key": "sync/inflight/sync-id/0123456789abcdef0123456789abcdef/content",
    "name": "big.pdf",
    "mime_type": "application/pdf",
    "version": "2026-10-29T10:00:00.000Z",
    "file_markings": ["marking-definition--1"],
    "no_trigger_import": True,
    "embedded": False,
}


def no_embedded_relationships(stix_object, types=None):
    return {
        "created_by": None,
        "object_marking": None,
        "object_label": None,
        "open_vocabs": {},
        "granted_refs": [],
        "kill_chain_phases": [],
        "object_refs": [],
        "external_references": [],
        "reports": {},
        "sample_refs": [],
    }


def capture_queries(stix2: OpenCTIStix2, monkeypatch) -> list:
    queries = []

    def fake_query(query, variables):
        queries.append({"query": query, "variables": variables})
        return {"data": {}}

    monkeypatch.setattr(stix2.opencti, "query", fake_query)
    return queries


def test_import_object_pushes_staged_sync_file_by_reference(
    opencti_stix2_no_server: OpenCTIStix2, monkeypatch
):
    stix2 = opencti_stix2_no_server
    stix2.opencti.sync_id = "sync-id"
    monkeypatch.setattr(
        stix2, "extract_embedded_relationships", no_embedded_relationships
    )
    queries = capture_queries(stix2, monkeypatch)
    captured_extras = {}

    def fake_import_from_stix2(**kwargs):
        captured_extras.update(kwargs["extras"])
        return {"id": "report-internal-id", "entity_type": "Report"}

    monkeypatch.setattr(
        stix2.opencti.report, "import_from_stix2", fake_import_from_stix2
    )
    stix_object = {
        "id": "report--11111111-1111-4111-8111-111111111111",
        "type": "report",
        "name": "Report",
        "x_opencti_files": [
            {"name": "small.txt", "data": "Zm9v", "mime_type": "text/plain"},
            STAGED_SYNC_FILE,
        ],
    }

    stix2.import_object(stix_object)

    assert [file.name for file in captured_extras["files"]] == ["small.txt"]
    assert len(queries) == 1
    assert "stixDomainObjectEdit(id: $id)" in queries[0]["query"]
    assert "importPushRef(fileRef: $fileRef)" in queries[0]["query"]
    assert "$fileRef: FileRefInput!" in queries[0]["query"]
    assert queries[0]["variables"] == {
        "id": "report-internal-id",
        "fileRef": EXPECTED_STAGED_FILE_REF,
    }


def test_import_observable_pushes_staged_sync_file_by_reference(
    opencti_stix2_no_server: OpenCTIStix2, monkeypatch
):
    stix2 = opencti_stix2_no_server
    stix2.opencti.sync_id = "sync-id"
    monkeypatch.setattr(
        stix2, "extract_embedded_relationships", no_embedded_relationships
    )
    queries = capture_queries(stix2, monkeypatch)
    captured_kwargs = {}

    def fake_create(**kwargs):
        captured_kwargs.update(kwargs)
        return {"id": "observable-internal-id", "entity_type": "IPv4-Addr"}

    monkeypatch.setattr(stix2.opencti.stix_cyber_observable, "create", fake_create)
    stix_object = {
        "id": "ipv4-addr--11111111-1111-4111-8111-111111111111",
        "type": "ipv4-addr",
        "value": "1.2.3.4",
        "extensions": {
            "extension-definition--ea279b3e-5c71-4632-ac08-831c66a786ba": {
                "files": [STAGED_SYNC_FILE]
            }
        },
    }

    stix2.import_observable(stix_object)

    assert captured_kwargs["files"] is None
    assert len(queries) == 1
    assert "stixCyberObservableEdit(id: $id)" in queries[0]["query"]
    assert "importPushRef(fileRef: $fileRef)" in queries[0]["query"]
    assert queries[0]["variables"] == {
        "id": "observable-internal-id",
        "fileRef": EXPECTED_STAGED_FILE_REF,
    }


def test_import_observable_creates_refs_before_a_refused_staged_sync_file(
    opencti_stix2_no_server: OpenCTIStix2, monkeypatch
):
    stix2 = opencti_stix2_no_server
    stix2.opencti.sync_id = "sync-id"
    monkeypatch.setattr(
        stix2, "extract_embedded_relationships", no_embedded_relationships
    )

    def refuse_query(*args, **kwargs):
        raise ValueError("Cannot copy referenced sync file")

    monkeypatch.setattr(stix2.opencti, "query", refuse_query)
    monkeypatch.setattr(
        stix2.opencti.stix_cyber_observable,
        "create",
        lambda **kwargs: {"id": "observable-internal-id", "entity_type": "IPv4-Addr"},
    )
    created_refs = []
    monkeypatch.setattr(
        stix2.opencti.stix_nested_ref_relationship,
        "create",
        lambda **kwargs: created_refs.append(kwargs),
    )
    stix_object = {
        "id": "ipv4-addr--11111111-1111-4111-8111-111111111111",
        "type": "ipv4-addr",
        "value": "1.2.3.4",
        "resolves_to_refs": ["mac-addr--22222222-2222-4222-8222-222222222222"],
        "extensions": {
            "extension-definition--ea279b3e-5c71-4632-ac08-831c66a786ba": {
                "files": [STAGED_SYNC_FILE]
            }
        },
    }

    with pytest.raises(ValueError):
        stix2.import_observable(stix_object)

    assert created_refs == [
        {
            "fromId": "observable-internal-id",
            "toId": "mac-addr--22222222-2222-4222-8222-222222222222",
            "relationship_type": "resolves-to",
        }
    ]


SECOND_STAGED_SYNC_FILE = {
    **STAGED_SYNC_FILE,
    "name": "other.pdf",
    "x_opencti_storage_key": "sync/inflight/sync-id/fedcba9876543210fedcba9876543210/content",
}

FUNCTIONAL_REFUSAL = ValueError(
    {"name": "FUNCTIONAL_ERROR", "error_message": "Cannot copy referenced sync file"}
)

FORBIDDEN_REFUSAL = ValueError(
    {
        "name": "FORBIDDEN_ACCESS",
        "error_message": "User trying to create the data has missing markings",
    }
)

LOCK_FAILURE = ValueError(
    {
        "name": "LOCK_ERROR",
        "error_message": "Execution timeout, too many concurrent call",
    }
)


def import_report_with_failing_first_staged_file(
    stix2: OpenCTIStix2, monkeypatch, first_error: ValueError
) -> list:
    stix2.opencti.sync_id = "sync-id"
    monkeypatch.setattr(
        stix2, "extract_embedded_relationships", no_embedded_relationships
    )
    monkeypatch.setattr(
        stix2.opencti.report,
        "import_from_stix2",
        lambda **kwargs: {"id": "report-internal-id", "entity_type": "Report"},
    )
    storage_keys = []

    def fail_first_query(query, variables):
        storage_keys.append(variables["fileRef"]["storage_key"])
        if len(storage_keys) == 1:
            raise first_error
        return {"data": {}}

    monkeypatch.setattr(stix2.opencti, "query", fail_first_query)
    stix_object = {
        "id": "report--11111111-1111-4111-8111-111111111111",
        "type": "report",
        "name": "Report",
        "x_opencti_files": [STAGED_SYNC_FILE, SECOND_STAGED_SYNC_FILE],
    }
    with pytest.raises(ValueError) as raised:
        stix2.import_object(stix_object)
    assert raised.value is first_error
    return storage_keys


def test_import_object_attaches_later_staged_sync_files_after_a_refusal(
    opencti_stix2_no_server: OpenCTIStix2, monkeypatch
):
    storage_keys = import_report_with_failing_first_staged_file(
        opencti_stix2_no_server, monkeypatch, FUNCTIONAL_REFUSAL
    )

    assert storage_keys == [
        STAGED_SYNC_FILE["x_opencti_storage_key"],
        SECOND_STAGED_SYNC_FILE["x_opencti_storage_key"],
    ]


def test_import_object_attaches_later_staged_sync_files_after_a_forbidden_marking(
    opencti_stix2_no_server: OpenCTIStix2, monkeypatch
):
    storage_keys = import_report_with_failing_first_staged_file(
        opencti_stix2_no_server, monkeypatch, FORBIDDEN_REFUSAL
    )

    assert storage_keys == [
        STAGED_SYNC_FILE["x_opencti_storage_key"],
        SECOND_STAGED_SYNC_FILE["x_opencti_storage_key"],
    ]


def test_import_object_stops_staged_sync_files_on_a_lock_error(
    opencti_stix2_no_server: OpenCTIStix2, monkeypatch
):
    storage_keys = import_report_with_failing_first_staged_file(
        opencti_stix2_no_server, monkeypatch, LOCK_FAILURE
    )

    assert storage_keys == [STAGED_SYNC_FILE["x_opencti_storage_key"]]


def test_import_object_skips_staged_sync_file_without_sync_id(
    opencti_stix2_no_server: OpenCTIStix2, monkeypatch, caplog
):
    stix2 = opencti_stix2_no_server
    monkeypatch.setattr(
        stix2, "extract_embedded_relationships", no_embedded_relationships
    )
    queries = capture_queries(stix2, monkeypatch)
    monkeypatch.setattr(
        stix2.opencti.report,
        "import_from_stix2",
        lambda **kwargs: {"id": "report-internal-id", "entity_type": "Report"},
    )
    stix_object = {
        "id": "report--11111111-1111-4111-8111-111111111111",
        "type": "report",
        "name": "Report",
        "x_opencti_files": [STAGED_SYNC_FILE],
    }

    stix2.import_object(stix_object)

    assert queries == []
    assert "sync/inflight" not in caplog.text
    error_records = [r for r in caplog.records if r.levelname == "ERROR"]
    assert len(error_records) == 1
    assert error_records[0].attributes == {
        "id": "report-internal-id",
        "files_count": 1,
    }
