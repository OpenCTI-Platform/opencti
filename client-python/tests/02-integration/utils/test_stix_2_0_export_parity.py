"""Parity between the legacy STIX export and the backend STIX 2.0 export.

The backend STIX 2.0 converter must produce the same bundle as the legacy
client-side converter (brainstorm decision of 2024-12-06), except for the
differences validated in the decision log and listed below.

The sweep exports one entity of every type covered by `EntityTestCases`,
`ExtraEntityTestCases` and `OBSERVABLE_DATA`. The migrated types use `_STIX_2_0_BACKEND_ENTITY_TYPES`
as in production; the other types are added to it inside the test only, so
that each migration chunk can check its types before migrating them.
"""

import base64
import json
from datetime import datetime, timezone
from typing import Dict

import pytest
from stix2 import TLP_GREEN, TLP_RED

from pycti.utils import opencti_stix2
from pycti.utils.opencti_stix2 import STIX_VERSION_2_0
from tests.cases.entities import (
    EntityTest,
    EntityTestCases,
    StixCoreRelationshipTest,
    StixSightingRelationshipTest,
    TaskTest,
)
from tests.utils import case_id, cases_of

# Differences validated in the decision log of issue #8832.
# 2026-11-05: spec_version is "2.0" (the legacy "2.1" was a bug).
# 2026-11-09: samples is only leaked by the legacy export (raw GraphQL key,
#   not STIX, ignored on import). The sample is exported as `sample_refs` by
#   both converters, and the legacy output is left unchanged.
ACCEPTED_DIFFERENCES = {"spec_version", "samples"}

# Same as ACCEPTED_DIFFERENCES, for one STIX object type only.
# 2026-11-13: the legacy export leaks the raw GraphQL `extensions` string of
#   these observables. STIX reserves `extensions` for a dictionary: the `stix2`
#   library cannot parse such an object, and the import drops the value.
ACCEPTED_DIFFERENCES_BY_STIX_TYPE = {
    stix_type: {"extensions"}
    for stix_type in ("file", "network-traffic", "process", "user-account")
}

# Known differences still to validate in the decision log. They are ignored
# so that the comparison of every other key stays enforced meanwhile.
# TODO(stix-2-0-migration): move each one to ACCEPTED_DIFFERENCES once
# validated, or fix the converter and remove it.
# - x_opencti_modified_at: only exported by the backend; the legacy readers do
#   not select it, although `import_from_stix2` reads it back.
PENDING_DIFFERENCES = {"x_opencti_modified_at"}

# Same as PENDING_DIFFERENCES, for one STIX object type only.
PENDING_DIFFERENCES_BY_STIX_TYPE = {
    # The legacy export leaks the raw GraphQL key `number_seen`.
    "observed-data": {"number_seen"},
    # The legacy export adds `data_source_ref` (without the `x-mitre-` prefix)
    # from the nested refs, next to `x_mitre_data_source_ref`. The import only
    # reads it on a `data-component`, not on an `x-mitre-data-component`.
    "x-mitre-data-component": {"data_source_ref"},
    # Only output by the backend converter. The import reads `x_opencti_order`
    # and `x_opencti_color` back, which the legacy export loses.
    "marking-definition": {
        "x_opencti_color",
        "x_opencti_id",
        "x_opencti_order",
        "x_opencti_type",
    },
    # The legacy export leaks two keys that the API computes from the results
    # instead of reading the stored value: `coverage_information` (average of
    # the results) and `external_uri` (URI of the only result). The backend
    # leaves them out, as the 2.1 converter does: each result exports its own.
    # Checked in `test_security_coverage_stix_2_0_export_matches_legacy_export`.
    "security-coverage": {"coverage_information", "external_uri"},
}


def _coverage_from_legacy(coverage_information):
    """Backend `coverage` / `x_opencti_coverage` of the legacy raw GraphQL
    `coverage_information`.

    No coverage (`null` on a relationship other than has-covered, or an empty
    list) is `None`: the backend leaves the key out.
    """
    if not coverage_information:
        return None
    return [
        {"name": item["coverage_name"], "score": item["coverage_score"]}
        for item in coverage_information
    ]


# Keys the legacy export outputs under another name or shape than the backend,
# per STIX type: legacy key -> (backend key, conversion of the legacy value).
# The legacy value is converted before the comparison, so that the key is
# still compared on every object of every bundle.
# TODO(stix-2-0-migration): validate them in the decision log.
# - security-coverage: the legacy export names the covered object after its
#   nested ref relationship, the backend uses `covered_ref`, the key the
#   import reads (the import cannot create a coverage without it).
# - relationship: on has-covered relationships, the only ones that store it,
#   the legacy export leaks the raw GraphQL `coverage_information`
#   (`coverage_name`, `coverage_score`); the backend outputs
#   `x_opencti_coverage` (`name`, `score`), the key the import reads (#20724).
# - security-coverage-result: same raw `coverage_information` leak as on
#   `relationship`; the backend outputs `coverage` (`name`, `score`), the key
#   the import reads.
PENDING_RENAMED_LEGACY_KEYS_BY_STIX_TYPE = {
    "relationship": {
        "coverage_information": ("x_opencti_coverage", _coverage_from_legacy)
    },
    "security-coverage": {"object_covered_ref": ("covered_ref", lambda ref: ref)},
    "security-coverage-result": {
        "coverage_information": ("coverage", _coverage_from_legacy)
    },
}

# Keys the legacy export leaves out because its GraphQL reader does not select
# them, while the backend exports the stored value. They are only ignored when
# the legacy object does not have them, so a value the backend loses is still
# caught.
# TODO(stix-2-0-migration): validate them in the decision log, then move them
# to the accepted differences.
# - identity: the embedded author is read with a partial fragment, without
#   `confidence` and `revoked`; no identity reader selects `roles`.
# - infrastructure: the reader does not select `aliases`.
# - report: the reader used in full mode (with files) does not select
#   `content`.
# - x-mitre-data-source: the Data-Source embedded in a Data-Component is read
#   with a partial fragment, without `labels`.
# - artifact: the reader does not select `x_opencti_additional_names`.
# - email-mime-part-type: the reader does not select `content_type` and `body`.
# - sighting: the reader does not select `revoked` (the import does not read
#   it on a sighting either).
# - security-coverage, security-coverage-result: the readers only select a
#   few keys (no dates, labels, description...). The author, external
#   references, files and organizations are lost on both paths: `prepare_export`
#   rebuilds them from raw keys that these readers do not select either.
PARTIAL_LEGACY_KEYS_BY_STIX_TYPE = {
    "identity": {"confidence", "revoked", "roles"},
    "infrastructure": {"aliases"},
    "report": {"content"},
    "x-mitre-data-source": {"labels"},
    "artifact": {"x_opencti_additional_names"},
    "email-mime-part-type": {"content_type", "body"},
    "sighting": {"revoked"},
    "security-coverage": {
        "confidence",
        "created",
        "description",
        "duration",
        "labels",
        "modified",
        "periodicity",
        "platforms_affinity",
        "revoked",
        "type_affinity",
    },
    "security-coverage-result": {
        "confidence",
        "created",
        "description",
        "labels",
        "modified",
        "revoked",
    },
}

# Not STIX core objects: they are not exported on their own.
NOT_EXPORTED_CASES = {
    "external_reference",
    "group",
    "kill_chain_phase",
    "label",
    "marking_definition",
    "role",
    "settings",
    "user",
}


class _SimpleEntityTest(EntityTest):
    """Entity created from fixed data with the given API sub-client."""

    client_name = None
    entity_data = {}

    def data(self) -> Dict:
        return dict(self.entity_data)

    def own_class(self):
        return getattr(self.api_client, self.client_name)


class _NarrativeTest(_SimpleEntityTest):
    client_name = "narrative"
    entity_data = {
        "name": "STIX 2.0 parity narrative",
        "description": "Narrative of the STIX 2.0 parity sweep",
    }


class _ChannelTest(_SimpleEntityTest):
    client_name = "channel"
    entity_data = {
        "name": "STIX 2.0 parity channel",
        "description": "Channel of the STIX 2.0 parity sweep",
        "channel_types": ["website"],
    }


class _EventTest(_SimpleEntityTest):
    client_name = "event"
    entity_data = {
        "name": "STIX 2.0 parity event",
        "description": "Event of the STIX 2.0 parity sweep",
    }


class _AdministrativeAreaTest(_SimpleEntityTest):
    client_name = "location"
    entity_data = {
        "type": "Administrative-Area",
        "name": "STIX 2.0 parity administrative area",
        "description": "Administrative area of the STIX 2.0 parity sweep",
        "latitude": 48.85,
        "longitude": 2.35,
    }


class _SecurityPlatformTest(_SimpleEntityTest):
    client_name = "identity"
    entity_data = {
        "type": "SecurityPlatform",
        "name": "STIX 2.0 parity security platform",
        "description": "Security platform of the STIX 2.0 parity sweep",
        "security_platform_type": "SIEM",
    }


class _LanguageTest(_SimpleEntityTest):
    client_name = "language"
    entity_data = {"name": "STIX 2.0 parity language"}

    def data(self) -> Dict:
        return {**self.entity_data, "aliases": _ALIASES}


class _GroupingTest(_SimpleEntityTest):
    client_name = "grouping"
    entity_data = {
        "name": "STIX 2.0 parity grouping",
        "description": "Grouping of the STIX 2.0 parity sweep",
        "context": "suspicious-activity",
    }


class _DataComponentWithDataSourceTest(EntityTest):
    """The Data-Source is added to the bundle in simple and full mode."""

    def setup(self):
        # The legacy export embeds the Data-Source from a partial fragment:
        # give it the keys that fragment does not read.
        self.label = self.api_client.label.create(value="stix-2-0-parity-source")
        self.data_source = self.api_client.data_source.create(
            name="STIX 2.0 parity data source",
            description="Data source of the STIX 2.0 parity data component",
            objectLabel=[self.label["id"]],
            aliases=_ALIASES,
            platforms=["windows"],
        )

    def data(self) -> Dict:
        return {
            "name": "STIX 2.0 parity data component",
            "description": "Data component of the STIX 2.0 parity sweep",
            "dataSource": self.data_source["id"],
        }

    def own_class(self):
        return self.api_client.data_component

    def teardown(self):
        self.api_client.stix_domain_object.delete(id=self.data_source["id"])
        self.api_client.label.delete(id=self.label["id"])


class _MalwareAnalysisWithRefsTest(EntityTest):
    """Single and multiple nested refs to observables."""

    def setup(self):
        create = self.api_client.stix_cyber_observable.create
        self.observables = {
            "sample": create(
                observableData={
                    "type": "file",
                    "name": "stix-2-0-parity-analysis-sample.exe",
                    "hashes": {"MD5": "0cc175b9c0f1b6a831c399e269772661"},
                }
            ),
            "operatingSystem": create(
                observableData={"type": "software", "name": "stix-2-0-parity-os"}
            ),
            "hostVm": create(
                observableData={"type": "software", "name": "stix-2-0-parity-vm"}
            ),
            "installedSoftware": create(
                observableData={"type": "software", "name": "stix-2-0-parity-tool"}
            ),
            "analysisSco": create(
                observableData={"type": "ipv4-addr", "value": "198.51.100.77"}
            ),
        }

    def data(self) -> Dict:
        ids = {key: item["id"] for key, item in self.observables.items()}
        return {
            "result_name": "STIX 2.0 parity analysis",
            "product": "Cuckoo",
            "version": "1",
            "sample": ids["sample"],
            "operatingSystem": ids["operatingSystem"],
            "hostVm": ids["hostVm"],
            "installedSoftware": [ids["installedSoftware"]],
            "analysisSco": [ids["analysisSco"]],
        }

    def own_class(self):
        return self.api_client.malware_analysis

    def teardown(self):
        for observable in self.observables.values():
            self.api_client.stix_cyber_observable.delete(id=observable["id"])


class _ReportWithNoteTest(EntityTest):
    """The legacy export filters the Note out of the report `object_refs`."""

    def setup(self):
        self.note = self.api_client.note.create(
            content="Note contained in the STIX 2.0 parity report"
        )

    def data(self) -> Dict:
        return {
            "name": "STIX 2.0 parity report with a note",
            "description": "Report of the STIX 2.0 parity sweep",
            "published": "2024-01-01T00:00:00.000Z",
            "report_types": ["threat-report"],
            "objects": [self.note["id"]],
        }

    def own_class(self):
        return self.api_client.report

    def teardown(self):
        self.api_client.stix_domain_object.delete(id=self.note["id"])


class ExtraEntityTestCases:
    """Exported types and shapes that `EntityTestCases` does not cover."""

    @staticmethod
    def case_narrative(api_client):
        return _NarrativeTest(api_client)

    @staticmethod
    def case_channel(api_client):
        return _ChannelTest(api_client)

    @staticmethod
    def case_event(api_client):
        return _EventTest(api_client)

    @staticmethod
    def case_location_administrative_area(api_client):
        return _AdministrativeAreaTest(api_client)

    @staticmethod
    def case_identity_security_platform(api_client):
        return _SecurityPlatformTest(api_client)

    @staticmethod
    def case_grouping(api_client):
        return _GroupingTest(api_client)

    @staticmethod
    def case_task(api_client):
        return TaskTest(api_client)

    @staticmethod
    def case_data_component_with_data_source(api_client):
        return _DataComponentWithDataSourceTest(api_client)

    @staticmethod
    def case_malware_analysis_with_refs(api_client):
        return _MalwareAnalysisWithRefsTest(api_client)

    @staticmethod
    def case_report_with_note(api_client):
        return _ReportWithNoteTest(api_client)

    @staticmethod
    def case_language(api_client):
        return _LanguageTest(api_client)


def _export_entity_type(entity_case, entity):
    if isinstance(entity_case, StixCoreRelationshipTest):
        return "stix-core-relationship"
    if isinstance(entity_case, StixSightingRelationshipTest):
        return "stix-sighting-relationship"
    return entity["entity_type"]


def _normalized(value):
    """Compare values regardless of list order, and of null versus absent."""
    if isinstance(value, dict):
        return {
            key: _normalized(item) for key, item in value.items() if item is not None
        }
    if isinstance(value, list):
        return sorted(
            (_normalized(item) for item in value),
            key=lambda item: json.dumps(item, sort_keys=True, default=str),
        )
    return value


def _differences(legacy_bundle, stix_2_0_bundle):
    """List the keys that differ, per STIX id, outside the ignored keys."""
    legacy_objects = {item["id"]: item for item in legacy_bundle["objects"]}
    stix_2_0_objects = {item["id"]: item for item in stix_2_0_bundle["objects"]}
    differences = {}
    for object_id in legacy_objects.keys() ^ stix_2_0_objects.keys():
        differences[object_id] = (
            "missing" if object_id in legacy_objects else "only in STIX 2.0"
        )
    for object_id in legacy_objects.keys() & stix_2_0_objects.keys():
        stix_type = object_id.split("--")[0]
        legacy_object = dict(legacy_objects[object_id])
        renamed_keys = PENDING_RENAMED_LEGACY_KEYS_BY_STIX_TYPE.get(stix_type, {})
        for legacy_key, (key, convert) in renamed_keys.items():
            if legacy_key in legacy_object:
                legacy_object[key] = convert(legacy_object.pop(legacy_key))
        legacy_object = _normalized(legacy_object)
        stix_2_0_object = _normalized(stix_2_0_objects[object_id])
        partial_legacy_keys = PARTIAL_LEGACY_KEYS_BY_STIX_TYPE.get(stix_type, set())
        ignored = (
            ACCEPTED_DIFFERENCES
            | ACCEPTED_DIFFERENCES_BY_STIX_TYPE.get(stix_type, set())
            | PENDING_DIFFERENCES
            | PENDING_DIFFERENCES_BY_STIX_TYPE.get(stix_type, set())
            | (partial_legacy_keys - legacy_object.keys())
        )
        keys = {
            key
            for key in legacy_object.keys() | stix_2_0_object.keys()
            if key not in ignored and legacy_object.get(key) != stix_2_0_object.get(key)
        }
        if keys:
            differences[object_id] = {
                key: {
                    "legacy": legacy_object.get(key),
                    "stix_2_0": stix_2_0_object.get(key),
                }
                for key in sorted(keys)
            }
    return differences


def _export_both(api_stix, entity_type, entity_id, mode, **options):
    """Export with both converters, with the same export options."""
    legacy_bundle = api_stix.get_stix_bundle_or_object_from_entity_id(
        entity_type=entity_type, entity_id=entity_id, mode=mode, **options
    )
    stix_2_0_bundle = api_stix.get_stix_bundle_or_object_from_entity_id(
        entity_type=entity_type,
        entity_id=entity_id,
        mode=mode,
        stix_version=STIX_VERSION_2_0,
        **options,
    )
    return legacy_bundle, stix_2_0_bundle


_FIRST = "2024-01-01T00:00:00.000Z"
_LAST = "2024-06-01T00:00:00.000Z"
_ALIASES = ["stix-2-0-parity-alias"]
_THREAT_ACTOR = {
    "aliases": _ALIASES,
    "first_seen": _FIRST,
    "last_seen": _LAST,
    "goals": ["parity"],
    "personal_motivations": ["revenge"],
    "primary_motivation": "ideology",
    "resource_level": "government",
    "roles": ["agent"],
    "secondary_motivations": ["dominance"],
    "sophistication": "expert",
    "threat_actor_types": ["crime-syndicate"],
    "x_opencti_score": 60,
}
_IDENTITY = {
    "contact_information": "parity@example.com",
    "roles": ["analyst"],
    "x_opencti_aliases": _ALIASES,
    "x_opencti_reliability": "A - Completely reliable",
    "x_opencti_score": 60,
}
_LOCATION = {"precision": 10.0, "x_opencti_aliases": _ALIASES}
_CASE = {"content": "<p>Parity content</p>", "priority": "P2", "severity": "high"}

# Every attribute the create method of each type sets, on top of the case data,
# so that a key dropped or added by one export does not go unnoticed.
RICH_DATA = {
    "attack_pattern": {
        "aliases": _ALIASES,
        "x_mitre_detection": "Parity detection",
        "x_mitre_id": "T9999",
        "x_mitre_permissions_required": ["User"],
        "x_mitre_platforms": ["Windows"],
    },
    "campaign": {
        "aliases": _ALIASES,
        "first_seen": _FIRST,
        "last_seen": _LAST,
        "objective": "Parity",
    },
    "course_of_action": {"x_mitre_id": "M9999", "x_opencti_aliases": _ALIASES},
    "incident": {
        "incident_type": "phishing",
        "severity": "high",
        "source": "Parity source",
        "x_opencti_score": 60,
    },
    "infrastructure": {
        "aliases": _ALIASES,
        "first_seen": _FIRST,
        "last_seen": _LAST,
        "infrastructure_types": ["botnet"],
    },
    "indicator": {
        "indicator_types": ["malicious-activity"],
        "pattern_version": "2.1",
        "x_mitre_platforms": ["windows"],
    },
    "intrusion_set": {
        "aliases": _ALIASES,
        "first_seen": _FIRST,
        "last_seen": _LAST,
        "goals": ["parity"],
        "primary_motivation": "ideology",
        "resource_level": "government",
        "secondary_motivations": ["dominance"],
        "x_opencti_score": 60,
    },
    "malware": {
        "aliases": _ALIASES,
        "architecture_execution_envs": ["x86"],
        "capabilities": ["evades-av"],
        "implementation_languages": ["c"],
        "is_family": False,
        "first_seen": _FIRST,
        "last_seen": _LAST,
        "malware_types": ["ransomware"],
        "x_opencti_score": 60,
    },
    "malware_analysis": {
        "analysis_definition_version": "1",
        "analysis_engine_version": "2",
        "analysis_started": _FIRST,
        "analysis_ended": _LAST,
        "configuration_version": "3",
        "modules": ["parity-module"],
        "result": "malicious",
    },
    "narrative": {"aliases": _ALIASES, "narrative_types": ["parity"]},
    "channel": {"aliases": _ALIASES},
    "event": {
        "aliases": _ALIASES,
        "event_types": ["conference"],
        "start_time": _FIRST,
        "stop_time": _LAST,
        "x_opencti_score": 60,
    },
    "threat_actor_group": _THREAT_ACTOR,
    "threat_actor_individual": _THREAT_ACTOR,
    "tool": {
        "aliases": _ALIASES,
        "tool_types": ["remote-access"],
        "tool_version": "1.0",
    },
    "vulnerability": {
        "x_opencti_aliases": _ALIASES,
        "x_opencti_cisa_kev": True,
        "x_opencti_cvss_vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "x_opencti_cvss_attack_vector": "NETWORK",
        "x_opencti_cvss_base_score": 9.8,
        "x_opencti_cvss_base_severity": "CRITICAL",
        "x_opencti_cvss_scope": "UNCHANGED",
        "x_opencti_cvss_v2_base_score": 7.5,
        "x_opencti_cvss_v4_base_score": 9.3,
        "x_opencti_cwe": ["CWE-79"],
        "x_opencti_epss_score": 0.5,
        "x_opencti_epss_percentile": 0.9,
        "x_opencti_first_seen_active": _FIRST,
        "x_opencti_score": 60,
    },
    "data_component": {"aliases": _ALIASES},
    "data_component_with_data_source": {"aliases": _ALIASES},
    "data_source": {
        "aliases": _ALIASES,
        "collection_layers": ["host"],
        "platforms": ["windows"],
    },
    "identity_organization": {
        **_IDENTITY,
        "x_opencti_organization_type": "vendor",
    },
    "identity_individual": {
        **_IDENTITY,
        "x_opencti_firstname": "Jane",
        "x_opencti_lastname": "Parity",
    },
    "identity_sector": _IDENTITY,
    "identity_system": _IDENTITY,
    "identity_security_platform": _IDENTITY,
    "location_city": _LOCATION,
    "location_country": _LOCATION,
    "location_region": _LOCATION,
    "location_position": _LOCATION,
    "location_administrative_area": _LOCATION,
    "report": {"content": "<p>Parity content</p>", "x_opencti_reliability": "B"},
    "report_with_note": {"content": "<p>Parity content</p>"},
    "note": {"content": "Parity content"},
    "opinion": {"authors": ["parity"], "explanation": "Parity explanation"},
    "grouping": {"content": "<p>Parity content</p>", "x_opencti_aliases": _ALIASES},
    "case_incident": {**_CASE, "response_types": ["data-leak"]},
    "case_rfi": {**_CASE, "information_types": ["parity"]},
    "case_rft": {**_CASE, "takedown_types": ["parity"]},
    "feedback": {"rating": 4},
    "task": {"due_date": _LAST},
}


# Minimal valid data of every observable type that `EntityTestCases` does not
# cover (it has IPv4-Addr, Domain-Name and Autonomous-System).
OBSERVABLE_DATA = {
    "ai_prompt": {"type": "ai-prompt", "value": "STIX 2.0 parity prompt"},
    "artifact": {
        "type": "artifact",
        "mime_type": "text/plain",
        "payload_bin": base64.b64encode(b"STIX 2.0 parity artifact").decode(),
        "hashes": {
            "SHA-256": "fa80fddae0bdf68436892594e9773196ac6705b55dc192ba5a02df54a471868a"
        },
        "x_opencti_additional_names": ["stix-2-0-parity-artifact.txt"],
    },
    "bank_account": {
        "type": "bank-account",
        "iban": "FR7630006000011234567890189",
        "bic": "AGRIFRPP",
        "account_number": "12345678901",
    },
    "credential": {"type": "credential", "value": "stix-2-0-parity:secret"},
    "cryptocurrency_wallet": {
        "type": "cryptocurrency-wallet",
        "value": "1Stix20ParityWallet",
    },
    "cryptographic_key": {"type": "cryptographic-key", "value": "stix-2-0-parity-key"},
    "directory": {"type": "directory", "path": "/tmp/stix-2-0-parity"},
    "email_addr": {
        "type": "email-addr",
        "value": "stix-2-0-parity@example.com",
        "display_name": "STIX 2.0 parity",
    },
    "email_message": {
        "type": "email-message",
        "is_multipart": False,
        "subject": "STIX 2.0 parity",
        "body": "STIX 2.0 parity body",
        "date": _FIRST,
    },
    "email_mime_part_type": {
        "type": "email-mime-part-type",
        "content_type": "text/plain",
        "body": "STIX 2.0 parity part",
    },
    "file": {
        "type": "file",
        "name": "stix-2-0-parity.exe",
        "size": 12,
        "hashes": {
            "MD5": "4a8a08f09d37b73795649038408b5f33",
            "SHA-256": "18ac3e7343f016890c510e93f935261169d9e3f565436429830faf0934f4f8e4",
        },
    },
    "hostname": {"type": "hostname", "value": "host.stix-2-0-parity"},
    "iccid": {"type": "iccid", "value": "8944500102198304827"},
    "imei": {"type": "imei", "value": "490154203237519"},
    "imsi": {"type": "imsi", "value": "310150123456780"},
    "ipv6_addr": {"type": "ipv6-addr", "value": "2001:db8::2020"},
    "mac_addr": {"type": "mac-addr", "value": "00:11:22:33:20:20"},
    "media_content": {
        "type": "media-content",
        "url": "https://example.com/stix-2-0-parity-media",
        "title": "STIX 2.0 parity media",
        "content": "STIX 2.0 parity content",
        "media_category": "article",
        "publication_date": _FIRST,
    },
    "mutex": {"type": "mutex", "name": "stix-2-0-parity-mutex"},
    "network_traffic": {
        "type": "network-traffic",
        "start": _FIRST,
        "src_port": 2020,
        "dst_port": 443,
        "protocols": ["tcp"],
    },
    "payment_card": {
        "type": "payment-card",
        "card_number": "4111111111112020",
        "holder_name": "STIX 2.0 parity",
        "expiration_date": _LAST,
        "cvv": 123,
    },
    "persona": {
        "type": "persona",
        "persona_name": "stix-2-0-parity-persona",
        "persona_type": "nickname",
    },
    "phone_number": {"type": "phone-number", "value": "+33100002020"},
    "process": {
        "type": "process",
        "pid": 2020,
        "command_line": "stix-2-0-parity.exe --run",
        "cwd": "/tmp",
        "created_time": _FIRST,
    },
    "software": {
        "type": "software",
        "name": "STIX 2.0 parity software",
        "vendor": "Parity",
        "version": "2.0",
        "cpe": "cpe:2.3:a:parity:stix:2.0:*:*:*:*:*:*:*",
        "languages": ["fr"],
    },
    "ssh_key": {
        "type": "ssh-key",
        "key_type": "ssh-rsa",
        "public_key": "AAAAB3NzaC1yc2E stix-2-0-parity",
        "fingerprint_sha256": "SHA256:stix20parity",
        "key_length": "2048",
    },
    "text": {"type": "text", "value": "STIX 2.0 parity text"},
    "tracking_number": {"type": "tracking-number", "value": "1Z999AA10123452020"},
    "url": {"type": "url", "value": "https://example.com/stix-2-0-parity"},
    "user_account": {
        "type": "user-account",
        "user_id": "stix-2-0-parity",
        "account_login": "stix-2-0-parity",
        "account_type": "unix",
        "is_privileged": True,
        "account_created": _FIRST,
    },
    "user_agent": {"type": "user-agent", "value": "Stix20Parity/1.0"},
    "windows_registry_key": {
        "type": "windows-registry-key",
        "key": "HKEY_LOCAL_MACHINE\\Software\\Stix20Parity",
        "modified_time": _FIRST,
        "number_of_subkeys": 1,
    },
    "windows_registry_value_type": {
        "type": "windows-registry-value-type",
        "name": "stix-2-0-parity-value",
        "data": "parity",
        "data_type": "REG_SZ",
    },
    "x509_certificate": {
        "type": "x509-certificate",
        "serial_number": "2020",
        "issuer": "CN=STIX 2.0 parity",
        "subject": "CN=STIX 2.0 parity",
        "validity_not_before": _FIRST,
        "validity_not_after": _LAST,
        "hashes": {
            "SHA-256": "f0e4c2f76c58916ec258f246851bea091d14d4247a2fc3e18694461b1816e13b"
        },
        "basic_constraints": "CA:FALSE",
        "name_constraints": "permitted;DNS:example.com",
        "key_usage": "digitalSignature",
        "extended_key_usage": "serverAuth",
        "subject_alternative_name": "DNS:stix-2-0-parity.example.com",
        "crl_distribution_points": "URI:https://example.com/parity.crl",
        "private_key_usage_period_not_before": _FIRST,
        "private_key_usage_period_not_after": _LAST,
        "certificate_policies": "2.23.140.1.2.1",
    },
}


class _ObservableTest(EntityTest):
    """Observable created from `OBSERVABLE_DATA`."""

    def __init__(self, api_client, observable_data):
        super().__init__(api_client)
        self.observable_data = observable_data

    def data(self) -> Dict:
        return {
            "observableData": {
                **self.observable_data,
                "x_opencti_description": "Observable of the STIX 2.0 parity sweep",
            },
            "x_opencti_score": 40,
        }

    def own_class(self):
        return self.api_client.stix_cyber_observable

    def base_class(self):
        return self.api_client.stix_cyber_observable


def _observable_case(name, observable_data):
    def case(api_client):
        return _ObservableTest(api_client, observable_data)

    case.__name__ = f"case_observable_{name}"
    return case


OBSERVABLE_CASES = [
    _observable_case(name, observable_data)
    for name, observable_data in OBSERVABLE_DATA.items()
]


@pytest.fixture(scope="module")
def related_objects(api_client):
    """Author, marking, label, external reference and contained objects."""
    author = api_client.identity.create(
        type="Organization",
        name="STIX 2.0 parity sweep author",
        description="Author of the STIX 2.0 parity sweep entities",
    )
    marking = api_client.marking_definition.read(id=TLP_GREEN["id"])
    label = api_client.label.create(value="stix-2-0-parity-sweep")
    external_reference = api_client.external_reference.create(
        source_name="stix-2-0-parity-sweep",
        url="https://example.com/stix-2-0-parity-sweep",
    )
    intrusion_set = api_client.intrusion_set.create(
        name="STIX 2.0 parity sweep intrusion set",
        description="Contained in the STIX 2.0 parity sweep containers",
    )
    tool = api_client.tool.create(
        name="STIX 2.0 parity sweep tool",
        description="Contained in the STIX 2.0 parity sweep containers",
    )
    relationship = api_client.stix_core_relationship.create(
        fromId=intrusion_set["id"],
        toId=tool["id"],
        relationship_type="uses",
        description="Contained in the STIX 2.0 parity sweep containers",
    )
    kill_chain_phase = api_client.kill_chain_phase.create(
        kill_chain_name="stix-2-0-parity-sweep",
        phase_name="execution",
        x_opencti_order=1,
    )
    me = api_client.query("query { me { id } }")["data"]["me"]
    # Keys that the create methods of other entity types ignore.
    yield {
        "createdBy": author["id"],
        "objectMarking": [marking["id"]],
        "objectLabel": [label["id"]],
        "externalReferences": [external_reference["id"]],
        "objects": [intrusion_set["id"], tool["id"], relationship["id"]],
        "killChainPhases": [kill_chain_phase["id"]],
        "objectAssignee": [me["id"]],
        "objectParticipant": [me["id"]],
        "lang": "fr",
        "confidence": 70,
        "x_opencti_modified_at": "2024-06-15T00:00:00.000Z",
    }
    api_client.kill_chain_phase.delete(id=kill_chain_phase["id"])
    api_client.stix_core_relationship.delete(id=relationship["id"])
    api_client.stix_domain_object.delete(id=tool["id"])
    api_client.stix_domain_object.delete(id=intrusion_set["id"])
    api_client.external_reference.delete(id=external_reference["id"])
    api_client.label.delete(id=label["id"])
    api_client.stix_domain_object.delete(id=author["id"])


@pytest.fixture(
    params=[
        case
        for case in cases_of(EntityTestCases)
        + cases_of(ExtraEntityTestCases)
        + OBSERVABLE_CASES
        if case_id(case) not in NOT_EXPORTED_CASES
    ],
    ids=case_id,
)
def exported_entity(request, api_client, related_objects):
    """Create one entity of the case type, with its related objects."""
    name = case_id(request.param)
    entity_case = request.param(api_client)
    entity_case.setup()
    entity = entity_case.own_class().create(
        **{**related_objects, **entity_case.data(), **RICH_DATA.get(name, {})}
    )
    yield name, _export_entity_type(entity_case, entity), entity
    entity_case.base_class().delete(id=entity["id"])
    entity_case.teardown()


@pytest.mark.parametrize("mode", ["simple", "full"])
def test_stix_2_0_export_matches_legacy_export(
    api_stix, monkeypatch, exported_entity, mode
):
    _, entity_type, entity = exported_entity
    # Force the backend path for this type, in this test only. The migrated
    # types keep it, as in production (e.g. for the embedded author). The
    # export type is the one the dispatch looks up: `stix-core-relationship`
    # for a relationship, whose entity type is its relationship type.
    monkeypatch.setattr(
        opencti_stix2,
        "_STIX_2_0_BACKEND_ENTITY_TYPES",
        opencti_stix2._STIX_2_0_BACKEND_ENTITY_TYPES | {entity_type},
    )

    legacy_bundle, stix_2_0_bundle = _export_both(
        api_stix, entity_type, entity["id"], mode
    )

    assert legacy_bundle["objects"], "the legacy export is empty"
    exported = [
        item
        for item in stix_2_0_bundle["objects"]
        if item.get("x_opencti_id") == entity["id"]
    ]
    assert [item["spec_version"] for item in exported] == ["2.0"]
    differences = _differences(legacy_bundle, stix_2_0_bundle)
    assert differences == {}, json.dumps(differences, indent=1, default=str)


@pytest.fixture
def rich_malware(api_client):
    """A Malware carrying every attribute and ref handled by the export."""
    marking = api_client.marking_definition.read(id=TLP_GREEN["id"])
    author = api_client.identity.create(
        type="Organization",
        name="STIX 2.0 parity author",
        description="Author of the STIX 2.0 parity malware",
    )
    label = api_client.label.create(value="stix-2-0-parity")
    kill_chain_phase = api_client.kill_chain_phase.create(
        kill_chain_name="stix-2-0-parity", phase_name="execution", x_opencti_order=1
    )
    external_reference = api_client.external_reference.create(
        source_name="stix-2-0-parity",
        url="https://example.com/stix-2-0-parity",
        external_id="PARITY-1",
        description="External reference of the parity malware",
    )
    api_client.external_reference.add_file(
        id=external_reference["id"],
        file_name="stix-2-0-parity-report.txt",
        data="External reference attachment of the parity malware",
        no_trigger_import=True,
    )
    sample = api_client.stix_cyber_observable.create(
        observableData={
            "type": "file",
            "name": "parity-sample.exe",
            "hashes": {"MD5": "5d41402abc4b2a76b9719d911017c592"},
        }
    )
    malware = api_client.malware.create(
        name="STIX 2.0 parity malware",
        description="Malware used to compare the legacy and 2.0 exports",
        aliases=["parity-alias"],
        malware_types=["ransomware"],
        is_family=False,
        first_seen="2024-01-01T00:00:00.000Z",
        last_seen="2024-06-01T00:00:00.000Z",
        architecture_execution_envs=["x86"],
        implementation_languages=["c"],
        capabilities=["evades-av"],
        confidence=80,
        x_opencti_score=70,
        x_opencti_modified_at="2024-06-15T00:00:00.000Z",
        createdBy=author["id"],
        objectMarking=[marking["id"]],
        objectLabel=[label["id"]],
        killChainPhases=[kill_chain_phase["id"]],
        externalReferences=[external_reference["id"]],
        samples=[sample["id"]],
    )
    yield malware
    api_client.stix_domain_object.delete(id=malware["id"])
    api_client.stix_cyber_observable.delete(id=sample["id"])
    api_client.external_reference.delete(id=external_reference["id"])
    api_client.kill_chain_phase.delete(id=kill_chain_phase["id"])
    api_client.label.delete(id=label["id"])
    api_client.stix_domain_object.delete(id=author["id"])


@pytest.mark.parametrize("mode", ["simple", "full"])
def test_malware_stix_2_0_export_matches_legacy_export(api_stix, rich_malware, mode):
    legacy_bundle, stix_2_0_bundle = _export_both(
        api_stix, "Malware", rich_malware["id"], mode
    )

    malware = {item["id"]: item for item in stix_2_0_bundle["objects"]}[
        rich_malware["standard_id"]
    ]
    assert malware["spec_version"] == "2.0"
    # Files are only read, and embedded, in full mode.
    if mode == "full":
        attached_files = malware["external_references"][0]["x_opencti_files"]
        assert attached_files[0]["name"] == "stix-2-0-parity-report.txt"
    assert _differences(legacy_bundle, stix_2_0_bundle) == {}


@pytest.fixture(scope="module")
def observable_graph(api_client, related_objects):
    """Observables linked by every kind of nested ref between observables."""
    created = []

    def create(observable_data):
        observable = api_client.stix_cyber_observable.create(
            observableData=observable_data, **related_objects
        )
        created.append(observable["id"])
        return observable

    def link(from_observable, to_observable, relationship_type):
        api_client.stix_nested_ref_relationship.create(
            fromId=from_observable["id"],
            toId=to_observable["id"],
            relationship_type=relationship_type,
        )

    ipv4 = create({"type": "ipv4-addr", "value": "198.51.100.120"})
    ipv6 = create({"type": "ipv6-addr", "value": "2001:db8::120"})
    mac = create({"type": "mac-addr", "value": "00:11:22:33:01:20"})
    autonomous_system = create({"type": "autonomous-system", "number": 64120})
    domain = create({"type": "domain-name", "value": "graph.stix-2-0-parity.com"})
    link(domain, ipv4, "obs_resolves-to")
    link(ipv4, mac, "obs_resolves-to")
    link(ipv4, autonomous_system, "obs_belongs-to")
    user = create({"type": "user-account", "user_id": "stix-2-0-parity-graph"})
    sender = create({"type": "email-addr", "value": "graph-from@example.com"})
    recipient = create({"type": "email-addr", "value": "graph-to@example.com"})
    link(sender, user, "obs_belongs-to")
    directory = create({"type": "directory", "path": "/tmp/stix-2-0-parity-graph"})
    artifact = create(
        {
            "type": "artifact",
            "mime_type": "text/plain",
            "payload_bin": base64.b64encode(b"STIX 2.0 parity graph").decode(),
            "hashes": {
                "SHA-256": "e61c3f2c9d2b9adc100bddac719b20e1da1d05a1c36cb955cd6930157831af17"
            },
        }
    )
    file = create({"type": "file", "name": "stix-2-0-parity-graph.exe"})
    link(file, directory, "parent-directory")
    link(file, artifact, "obs_content")
    link(directory, file, "contains")
    mime_part = create(
        {
            "type": "email-mime-part-type",
            "content_type": "text/plain",
            "body": "STIX 2.0 parity graph part",
        }
    )
    link(mime_part, artifact, "body-raw")
    email_message = create(
        {"type": "email-message", "is_multipart": True, "subject": "Parity graph"}
    )
    link(email_message, sender, "from")
    link(email_message, recipient, "to")
    link(email_message, recipient, "cc")
    link(email_message, mime_part, "body-multipart")
    link(email_message, artifact, "raw-email")
    link(email_message, file, "contains")
    network_traffic = create(
        {
            "type": "network-traffic",
            "dst_port": 443,
            "src_ref": ipv4["id"],
            "dst_ref": ipv6["id"],
        }
    )
    process = create(
        {"type": "process", "pid": 120, "command_line": "stix-2-0-parity-graph.exe"}
    )
    link(process, file, "image")
    link(process, network_traffic, "opened-connection")
    link(process, user, "creator-user")
    registry_key = create(
        {
            "type": "windows-registry-key",
            "key": "HKEY_LOCAL_MACHINE\\Software\\Stix20ParityGraph",
            "values": [{"name": "graph", "data": "parity", "data_type": "REG_SZ"}],
        }
    )
    link(registry_key, user, "creator-user")
    # `stixNestedRefRelationships` ignores `relationship_type`: filter here.
    created.extend(
        item["to"]["id"]
        for item in api_client.stix_nested_ref_relationship.list(
            fromId=registry_key["id"]
        )
        if item["relationship_type"] == "values"
    )
    yield [api_client.stix_cyber_observable.read(id=item) for item in created]
    for observable_id in reversed(created):
        api_client.stix_cyber_observable.delete(id=observable_id)


@pytest.mark.parametrize("mode", ["simple", "full"])
def test_observable_refs_stix_2_0_export_matches_legacy_export(
    api_stix, observable_graph, mode
):
    differences = {}
    for observable in observable_graph:
        legacy_bundle, stix_2_0_bundle = _export_both(
            api_stix, observable["entity_type"], observable["id"], mode
        )
        observable_differences = _differences(legacy_bundle, stix_2_0_bundle)
        if observable_differences:
            differences[observable["standard_id"]] = observable_differences

    assert differences == {}, json.dumps(differences, indent=1, default=str)


@pytest.fixture(scope="module")
def rich_email_message(api_client, related_objects):
    """An Email-Message with an attached file and a ref under TLP:RED."""
    red = api_client.marking_definition.read(id=TLP_RED["id"])
    external_reference = api_client.external_reference.create(
        source_name="stix-2-0-parity-email",
        url="https://example.com/stix-2-0-parity-email",
    )
    api_client.external_reference.add_file(
        id=external_reference["id"],
        file_name="stix-2-0-parity-email.txt",
        data="External reference attachment of the parity email",
        no_trigger_import=True,
    )
    create = api_client.stix_cyber_observable.create
    sender = create(
        observableData={"type": "email-addr", "value": "rich-from@example.com"},
        **related_objects,
    )
    mime_part = create(
        observableData={
            "type": "email-mime-part-type",
            "content_type": "text/plain",
            "body": "STIX 2.0 parity rich part",
        },
        **related_objects,
    )
    red_attachment = create(
        observableData={"type": "file", "name": "stix-2-0-parity-red.exe"},
        objectMarking=[red["id"]],
    )
    email_message = create(
        observableData={
            "type": "email-message",
            "is_multipart": True,
            "subject": "STIX 2.0 parity rich email",
        },
        **{**related_objects, "externalReferences": [external_reference["id"]]},
    )
    for target, relationship_type in [
        (sender, "from"),
        (mime_part, "body-multipart"),
        (red_attachment, "contains"),
    ]:
        api_client.stix_nested_ref_relationship.create(
            fromId=email_message["id"],
            toId=target["id"],
            relationship_type=relationship_type,
        )
    yield email_message, red_attachment
    for observable in (email_message, red_attachment, mime_part, sender):
        api_client.stix_cyber_observable.delete(id=observable["id"])
    api_client.external_reference.delete(id=external_reference["id"])


# Export filter of a user whose content max marking is below TLP:RED, as
# built by `getExportFilter` on the platform side.
def _access_filter_excluding(marking_id):
    return {
        "mode": "and",
        "filters": [
            {
                "key": "objectMarking",
                "mode": "and",
                "operator": "not_eq",
                "values": [marking_id],
            }
        ],
        "filterGroups": [],
    }


@pytest.mark.parametrize("mode", ["simple", "full"])
@pytest.mark.parametrize("option", ["default", "no_custom_attributes", "access_filter"])
def test_rich_email_message_stix_2_0_export_matches_legacy_export(
    api_client, api_stix, rich_email_message, mode, option
):
    email_message, red_attachment = rich_email_message
    options = {
        "default": {},
        "no_custom_attributes": {"no_custom_attributes": True},
        "access_filter": {
            "access_filter": _access_filter_excluding(
                api_client.marking_definition.read(id=TLP_RED["id"])["id"]
            )
        },
    }[option]

    legacy_bundle, stix_2_0_bundle = _export_both(
        api_stix, "Email-Message", email_message["id"], mode, **options
    )

    objects = {item["id"]: item for item in stix_2_0_bundle["objects"]}
    exported = objects[email_message["standard_id"]]
    # The access filter applies to the nested ref relationships, not to their
    # targets: both exports keep the ref, and only leave the TLP:RED object
    # out of the full bundle.
    assert exported["contains_refs"] == [red_attachment["standard_id"]]
    if mode == "full":
        assert (red_attachment["standard_id"] in objects) == (option != "access_filter")
    # Files are only read, and embedded, in full mode.
    if mode == "full" and option != "no_custom_attributes":
        attached_files = exported["external_references"][0]["x_opencti_files"]
        assert attached_files[0]["name"] == "stix-2-0-parity-email.txt"
    differences = _differences(legacy_bundle, stix_2_0_bundle)
    assert differences == {}, json.dumps(differences, indent=1, default=str)


@pytest.fixture(
    params=[
        {"type": "file", "name": "stix-2-0-parity-extensions.exe"},
        {"type": "network-traffic", "dst_port": 2021},
        {"type": "process", "command_line": "stix-2-0-parity-extensions.exe"},
        {"type": "user-account", "user_id": "stix-2-0-parity-extensions"},
    ],
    ids=lambda observable_data: observable_data["type"],
)
def observable_with_extensions(request, api_client):
    """An observable whose `extensions` attribute is set (only by an update)."""
    observable = api_client.stix_cyber_observable.create(observableData=request.param)
    api_client.stix_cyber_observable.update_field(
        id=observable["id"], input={"key": "extensions", "value": "parity"}
    )
    yield observable
    api_client.stix_cyber_observable.delete(id=observable["id"])


def test_observable_extensions_are_not_exported_in_stix_2_0(
    api_stix, observable_with_extensions
):
    """Accepted difference: the raw `extensions` string is not reproduced."""
    legacy_bundle, stix_2_0_bundle = _export_both(
        api_stix,
        observable_with_extensions["entity_type"],
        observable_with_extensions["id"],
        "simple",
    )

    standard_id = observable_with_extensions["standard_id"]

    def exported(bundle):
        return next(item for item in bundle["objects"] if item["id"] == standard_id)

    assert exported(legacy_bundle)["extensions"] == "parity"
    assert "extensions" not in exported(stix_2_0_bundle)
    differences = _differences(legacy_bundle, stix_2_0_bundle)
    assert differences == {}, json.dumps(differences, indent=1, default=str)


@pytest.fixture
def indicator_with_equal_validity_dates(api_client):
    """An Indicator whose `valid_until` was updated to its `valid_from`."""
    indicator = api_client.indicator.create(
        name="STIX 2.0 parity indicator with equal validity dates",
        pattern_type="stix",
        pattern="[ipv4-addr:value = '198.51.100.91']",
        x_opencti_main_observable_type="IPv4-Addr",
        valid_from=_FIRST,
        valid_until=_LAST,
    )
    # Equal dates are set with an update, after the creation.
    api_client.stix_domain_object.update_field(
        id=indicator["id"], input={"key": "valid_until", "value": _FIRST}
    )
    yield indicator
    api_client.stix_domain_object.delete(id=indicator["id"])


def test_indicator_equal_validity_dates_match_legacy_export(
    api_stix, indicator_with_equal_validity_dates
):
    """Both exports move `valid_until` one second after `valid_from`.

    The STIX specification requires `valid_until` to be after `valid_from`.
    The legacy export formats the new date with microseconds, so the two
    dates are compared as timestamps.
    """
    indicator_id = indicator_with_equal_validity_dates["id"]
    legacy_bundle, stix_2_0_bundle = _export_both(
        api_stix, "Indicator", indicator_id, "simple"
    )

    def valid_until(bundle):
        indicator = next(
            item
            for item in bundle["objects"]
            if item.get("x_opencti_id") == indicator_id
        )
        # STIX timestamps end with `Z`, which is replaced by an explicit UTC offset.
        return datetime.fromisoformat(indicator["valid_until"].replace("Z", "+00:00"))

    expected = datetime(2024, 1, 1, 0, 0, 1, tzinfo=timezone.utc)
    assert valid_until(legacy_bundle) == valid_until(stix_2_0_bundle) == expected
    differences = _differences(legacy_bundle, stix_2_0_bundle)
    assert [set(keys) for keys in differences.values()] == [{"valid_until"}]


@pytest.fixture
def position_at_zero_coordinates(api_client):
    """A Position on the equator and the prime meridian."""
    position = api_client.location.create(
        type="Position",
        name="STIX 2.0 parity position at zero coordinates",
        latitude=0.0,
        longitude=0.0,
    )
    yield position
    api_client.stix_domain_object.delete(id=position["id"])


@pytest.mark.parametrize("mode", ["simple", "full"])
def test_position_zero_coordinates_match_legacy_export(
    api_stix, position_at_zero_coordinates, mode
):
    """Both exports keep a latitude and a longitude of 0."""
    position_id = position_at_zero_coordinates["id"]
    legacy_bundle, stix_2_0_bundle = _export_both(
        api_stix, "Position", position_id, mode
    )
    for bundle in (legacy_bundle, stix_2_0_bundle):
        position = next(
            item
            for item in bundle["objects"]
            if item.get("x_opencti_id") == position_id
        )
        assert (position["latitude"], position["longitude"]) == (0, 0)
    assert _differences(legacy_bundle, stix_2_0_bundle) == {}


_ENDPOINT_REF_KEYS = (
    "source_ref",
    "target_ref",
    "sighting_of_ref",
    "where_sighted_refs",
)


@pytest.fixture(scope="module")
def rich_relationships(api_client, related_objects):
    """A relationship, a relationship to an observable and a sighting.

    The tool is TLP:RED, so that the access filter of the test excludes the
    target of the relationship and the sighted object.
    """
    red_marking = api_client.marking_definition.read(id=TLP_RED["id"])
    intrusion_set = api_client.intrusion_set.create(
        name="STIX 2.0 parity SRO intrusion set",
        objectMarking=related_objects["objectMarking"],
    )
    red_tool = api_client.tool.create(
        name="STIX 2.0 parity SRO red tool", objectMarking=[red_marking["id"]]
    )
    victim = api_client.identity.create(
        type="Organization", name="STIX 2.0 parity SRO victim"
    )
    ip_address = api_client.stix_cyber_observable.create(
        observableData={"type": "ipv4-addr", "value": "198.51.100.42"}
    )
    common = {
        key: related_objects[key]
        for key in (
            "createdBy",
            "objectMarking",
            "objectLabel",
            "externalReferences",
            "confidence",
            "x_opencti_modified_at",
        )
    }
    relationship = api_client.stix_core_relationship.create(
        fromId=intrusion_set["id"],
        toId=red_tool["id"],
        relationship_type="uses",
        description="Relationship of the STIX 2.0 parity sweep",
        start_time=_FIRST,
        stop_time=_LAST,
        lang="en",
        killChainPhases=related_objects["killChainPhases"],
        coverage_information=[
            {"coverage_name": "STIX 2.0 parity", "coverage_score": 50}
        ],
        **common,
    )
    # A statement marking: both exports remove every `tlp:` from its value.
    statement_marking = api_client.marking_definition.create(
        definition_type="statement",
        definition="STIX 2.0 parity tlp:statement tlp:copy",
        x_opencti_order=0,
        x_opencti_color="#ffffff",
    )
    observable_relationship = api_client.stix_core_relationship.create(
        fromId=intrusion_set["id"],
        toId=ip_address["id"],
        relationship_type="related-to",
        **{
            **common,
            "objectMarking": common["objectMarking"] + [statement_marking["id"]],
        },
    )
    sighting = api_client.stix_sighting_relationship.create(
        fromId=red_tool["id"],
        toId=victim["id"],
        description="Sighting of the STIX 2.0 parity sweep",
        first_seen=_FIRST,
        last_seen=_LAST,
        count=3,
        x_opencti_negative=True,
        **common,
    )
    # Exported type, relationship, and its endpoint refs without access filter.
    yield {
        "relationship": (
            "stix-core-relationship",
            relationship,
            {
                "source_ref": intrusion_set["standard_id"],
                "target_ref": red_tool["standard_id"],
            },
        ),
        "observable_relationship": (
            "stix-core-relationship",
            observable_relationship,
            {
                "source_ref": intrusion_set["standard_id"],
                "target_ref": ip_address["standard_id"],
            },
        ),
        "sighting": (
            "stix-sighting-relationship",
            sighting,
            {
                "sighting_of_ref": red_tool["standard_id"],
                "where_sighted_refs": [victim["standard_id"]],
            },
        ),
    }, (red_marking, red_tool["standard_id"])
    api_client.stix_sighting_relationship.delete(id=sighting["id"])
    api_client.stix_core_relationship.delete(id=observable_relationship["id"])
    api_client.marking_definition.delete(id=statement_marking["id"])
    api_client.stix_core_relationship.delete(id=relationship["id"])
    api_client.stix_cyber_observable.delete(id=ip_address["id"])
    for entity in (victim, red_tool, intrusion_set):
        api_client.stix_domain_object.delete(id=entity["id"])


@pytest.mark.parametrize("mode", ["simple", "full"])
@pytest.mark.parametrize("option", ["default", "no_custom_attributes", "access_filter"])
@pytest.mark.parametrize(
    "case", ["relationship", "observable_relationship", "sighting"]
)
def test_rich_relationship_stix_2_0_export_matches_legacy_export(
    api_stix, rich_relationships, case, mode, option
):
    relationships, (red_marking, red_tool_id) = rich_relationships
    entity_type, relationship, endpoint_refs = relationships[case]
    options = {
        "default": {},
        "no_custom_attributes": {"no_custom_attributes": True},
        "access_filter": {"access_filter": _access_filter_excluding(red_marking["id"])},
    }[option]

    legacy_bundle, stix_2_0_bundle = _export_both(
        api_stix, entity_type, relationship["id"], mode, **options
    )

    exported = {item["id"]: item for item in stix_2_0_bundle["objects"]}[
        relationship["standard_id"]
    ]
    assert exported["spec_version"] == "2.0"
    # Both exports leave out the ref to the TLP:RED tool that the filter
    # excludes, and keep the other endpoint refs.
    if option == "access_filter":
        endpoint_refs = {
            key: value for key, value in endpoint_refs.items() if value != red_tool_id
        }
    assert {key: exported.get(key) for key in _ENDPOINT_REF_KEYS} == {
        key: endpoint_refs.get(key) for key in _ENDPOINT_REF_KEYS
    }
    # The marking definitions come from the backend converter too.
    markings = [
        item
        for item in stix_2_0_bundle["objects"]
        if item["type"] == "marking-definition"
    ]
    # Without custom attributes, only the full mode has markings: the related
    # objects are exported with their custom attributes, as in legacy.
    if option != "no_custom_attributes" or mode == "full":
        assert markings
    assert all("x_opencti_order" in marking for marking in markings)
    # The platform only stores coverage information on has-covered
    # relationships: the one given to this `uses` relationship is dropped,
    # so neither export has it.
    if case == "relationship":
        legacy_relationship = {item["id"]: item for item in legacy_bundle["objects"]}[
            relationship["standard_id"]
        ]
        assert "coverage_information" not in legacy_relationship
        assert "coverage_information" not in exported
        assert "coverage" not in exported
    differences = _differences(legacy_bundle, stix_2_0_bundle)
    assert differences == {}, json.dumps(differences, indent=1, default=str)


@pytest.mark.parametrize("mode", ["simple", "full"])
@pytest.mark.parametrize("export", ["export_list", "export_selected"])
def test_relationship_list_stix_2_0_export_matches_legacy_export(
    api_client, api_stix, rich_relationships, export, mode
):
    """List and selection exports of relationships and sightings."""
    relationships, _ = rich_relationships

    def export_both(entity_type, ids):
        bundles = []
        for stix_version in (None, STIX_VERSION_2_0):
            if export == "export_list":
                bundles.append(
                    api_stix.export_list(
                        entity_type,
                        filters={
                            "mode": "and",
                            "filters": [{"key": "ids", "values": ids}],
                            "filterGroups": [],
                        },
                        mode=mode,
                        stix_version=stix_version,
                    )
                )
            else:
                # Read again for each export: `generate_export` edits the entity.
                reader = api_stix.get_reader(entity_type)
                bundles.append(
                    api_stix.export_selected(
                        [reader(id=entity_id) for entity_id in ids],
                        mode=mode,
                        stix_version=stix_version,
                    )
                )
        return bundles

    for entity_type in ("stix-core-relationship", "stix-sighting-relationship"):
        ids = [
            relationship["id"]
            for exported_type, relationship, _ in relationships.values()
            if exported_type == entity_type
        ]
        legacy_bundle, stix_2_0_bundle = export_both(entity_type, ids)

        exported = {
            item["x_opencti_id"]: item
            for item in stix_2_0_bundle["objects"]
            if item.get("x_opencti_id") in ids
        }
        assert sorted(exported) == sorted(ids)
        assert {item["spec_version"] for item in exported.values()} == {"2.0"}
        differences = _differences(legacy_bundle, stix_2_0_bundle)
        assert differences == {}, json.dumps(differences, indent=1, default=str)


SECURITY_COVERAGE_EXTERNAL_URI = "https://example.com/stix-2-0-parity/scenario"


@pytest.fixture(scope="module")
def security_coverage_graph(api_client, related_objects):
    """A security coverage of an intrusion set, created as OpenAEV does.

    The result data given to the coverage (`external_uri`, coverage
    information and dates) makes the platform create exactly one result, so
    that the API computes the coverage `external_uri` from it.

    The intrusion set is TLP:RED, so that the access filter of the test
    excludes the covered object from the full bundle.
    """
    red_marking = api_client.marking_definition.read(id=TLP_RED["id"])
    covered = api_client.intrusion_set.create(
        name="STIX 2.0 parity covered intrusion set",
        objectMarking=[red_marking["id"]],
    )
    coverage = None
    try:
        coverage = api_client.security_coverage.create(
            name="STIX 2.0 parity security coverage",
            description="Security coverage of the STIX 2.0 parity sweep",
            objectCovered=covered["id"],
            external_uri=SECURITY_COVERAGE_EXTERNAL_URI,
            auto_enrichment_disable=True,
            periodicity="P1D",
            duration="PT1H",
            type_affinity="ENDPOINT",
            platforms_affinity=["windows"],
            coverage_last_result=_LAST,
            coverage_valid_from=_FIRST,
            coverage_valid_to=_LAST,
            coverage_information=[
                {"coverage_name": "PREVENTION", "coverage_score": 60},
                {"coverage_name": "DETECTION", "coverage_score": 80},
            ],
            **{
                key: related_objects[key]
                for key in (
                    "createdBy",
                    "objectMarking",
                    "objectLabel",
                    "externalReferences",
                )
            },
        )
        [result] = api_client.security_coverage.read(id=coverage["id"])["results"]
        result = api_client.security_coverage_result.read(id=result["id"])
        yield {"coverage": coverage, "result": result}, red_marking, covered
    finally:
        if coverage is not None:
            # Also deletes the result.
            api_client.security_coverage.delete(id=coverage["id"])
        api_client.stix_domain_object.delete(id=covered["id"])


@pytest.mark.parametrize("mode", ["simple", "full"])
@pytest.mark.parametrize("option", ["default", "no_custom_attributes", "access_filter"])
@pytest.mark.parametrize("case", ["coverage", "result"])
def test_security_coverage_stix_2_0_export_matches_legacy_export(
    api_stix, security_coverage_graph, case, mode, option
):
    entities, red_marking, covered = security_coverage_graph
    entity = entities[case]
    options = {
        "default": {},
        "no_custom_attributes": {"no_custom_attributes": True},
        "access_filter": {"access_filter": _access_filter_excluding(red_marking["id"])},
    }[option]

    legacy_bundle, stix_2_0_bundle = _export_both(
        api_stix, entity["entity_type"], entity["id"], mode, **options
    )

    legacy = {item["id"]: item for item in legacy_bundle["objects"]}[
        entity["standard_id"]
    ]
    exported = {item["id"]: item for item in stix_2_0_bundle["objects"]}[
        entity["standard_id"]
    ]
    assert exported["spec_version"] == "2.0"
    if case == "coverage":
        # Only the legacy export leaks the values computed from the results.
        assert legacy["coverage_information"]
        assert legacy["external_uri"] == SECURITY_COVERAGE_EXTERNAL_URI
        assert "coverage" not in exported
        assert "coverage_information" not in exported
        assert "external_uri" not in exported
        # Both exports keep the ref to the covered object, even when the
        # access filter excludes it: the filter applies to the markings of
        # the nested ref relationship, not to its target.
        assert exported["covered_ref"] == legacy["object_covered_ref"]
        assert exported["covered_ref"] == covered["standard_id"]
    else:
        # Same coverage information, with the keys the import reads.
        assert exported["coverage"]
        assert _normalized(exported["coverage"]) == _normalized(
            _coverage_from_legacy(legacy["coverage_information"])
        )
        assert exported["external_uri"] == SECURITY_COVERAGE_EXTERNAL_URI
        assert exported["result_of_ref"] == entities["coverage"]["standard_id"]
    if mode == "full":
        bundles = (legacy_bundle, stix_2_0_bundle)
        bundled = [{item["id"] for item in b["objects"]} for b in bundles]
        if option == "access_filter":
            assert all(covered["standard_id"] not in ids for ids in bundled)
        elif case == "coverage":
            assert all(covered["standard_id"] in ids for ids in bundled)
    differences = _differences(legacy_bundle, stix_2_0_bundle)
    assert differences == {}, json.dumps(differences, indent=1, default=str)
