import base64
import copy
import datetime
import json
import math
import mimetypes
import os
import random
import re
import time
import traceback
import uuid
from typing import Any, Dict, List, Optional, Tuple, Union
from urllib.parse import quote, unquote, urljoin, urlparse

import dateutil.parser
import pytz
from cachetools import LRUCache
from opentelemetry import metrics
from requests import RequestException, Timeout
from typing_extensions import deprecated

from pycti.entities.opencti_identity import Identity
from pycti.utils.constants import (
    IdentityTypes,
    LocationTypes,
    MultipleRefRelationship,
    StixCyberObservableTypes,
    ThreatActorTypes,
)
from pycti.utils.opencti_procedure_utils import PROCEDURE_STIX_TYPE
from pycti.utils.opencti_stix2_markdown_embedded_file_utils import (
    rewrite_markdown_images,
)
from pycti.utils.opencti_stix2_splitter import OpenCTIStix2Splitter
from pycti.utils.opencti_stix2_update import OpenCTIStix2Update
from pycti.utils.opencti_stix2_utils import (
    EPOCH,
    NOT_PROVIDED,
    OBSERVABLES_VALUE_INT,
    STIX_CORE_OBJECTS,
    STIX_CYBER_OBSERVABLE_MAPPING,
    STIX_META_OBJECTS,
    OpenCTIStix2Utils,
    is_custom_field_input_value,
)

utc = pytz.UTC

# For Python 3.11+, datetime.UTC is preferred over datetime.timezone.utc
# Fallback to datetime.timezone.utc for older Python versions
UTC = getattr(datetime, "UTC", datetime.timezone.utc)

# Spec version
SPEC_VERSION = "2.1"
ERROR_TYPE_LOCK = "LOCK_ERROR"
ERROR_TYPE_MISSING_REFERENCE = "MISSING_REFERENCE_ERROR"
ERROR_TYPE_BAD_GATEWAY = "Bad Gateway"
ERROR_TYPE_DRAFT_LOCK = "DRAFT_LOCKED"
ERROR_TYPE_WORK_NOT_ALIVE = "WORK_NOT_ALIVE"
ERROR_TYPE_TIMEOUT = "Request timed out"
ERROR_TYPE_FUNCTIONAL = "FUNCTIONAL_ERROR"

#: Platform "doc_code" are a stable contract.
EXPECTED_FUNCTIONAL_ERROR_DOC_CODES = [
    "INCORRECT_OBSERVABLE_FORMAT",
    "INCORRECT_INDICATOR_FORMAT",
    "INDICATOR_PATTERN_EXCLUDED",
]

#: Maximum size of the item payload reported as bundle too large
MAX_REPORTED_SOURCE_LENGTH = 50000

#: STIX types of the containers whose object_refs prepare_export builds;
#: an empty one is exported with object_refs: [] like the server-side converter.
CONTAINER_STIX_TYPES = (
    "report",
    "note",
    "opinion",
    "observed-data",
    "grouping",
    "x-opencti-case-incident",
    "x-opencti-feedback",
    "x-opencti-case-rfi",
    "x-opencti-case-rft",
    "x-opencti-task",
)

#: STIX Extension ID for OpenCTI custom objects and properties
STIX_EXT_OCTI: str = "extension-definition--ea279b3e-5c71-4632-ac08-831c66a786ba"

#: Value of the GraphQL ``Version`` enum to request a STIX 2.0 export
STIX_VERSION_2_0: str = "stix_2_0"

# STIX 2.0 export: entity types whose serialization is delegated to the
# GraphQL ``toStix(version: stix_2_0)`` field instead of the legacy converter.
# Only used when the caller opts in with ``stix_version=STIX_VERSION_2_0``.
# Every exportable type is migrated: SDOs (containers included), SCOs,
# relationships and sightings. Relationships are listed by their abstract
# type, see `_stix_2_0_dispatch_type`.
# TODO(stix-2-0-migration): drop this set and the legacy code path in
# `generate_export` / `prepare_export` once the backend export is the default.
_STIX_2_0_BACKEND_ENTITY_TYPES = frozenset(
    {
        # Non-container SDOs
        "Attack-Pattern",
        "Campaign",
        "Channel",
        "Course-Of-Action",
        "Data-Component",
        "Data-Source",
        "Event",
        "Incident",
        "Indicator",
        "Infrastructure",
        "Intrusion-Set",
        "Language",
        "Malware",
        "Malware-Analysis",
        "Narrative",
        "Security-Coverage",
        "Security-Coverage-Result",
        "Threat-Actor-Group",
        "Threat-Actor-Individual",
        "Tool",
        "Vulnerability",
        # Identities
        "Individual",
        "Organization",
        "Sector",
        "SecurityPlatform",
        "System",
        # Locations
        "Administrative-Area",
        "City",
        "Country",
        "Position",
        "Region",
        # Containers
        "Case-Incident",
        "Case-Rfi",
        "Case-Rft",
        "Feedback",
        "Grouping",
        "Note",
        "Observed-Data",
        "Opinion",
        "Report",
        "Task",
        # Observables (Simple-Observable is not a stored type)
        "AI-Prompt",
        "Artifact",
        "Autonomous-System",
        "Bank-Account",
        "Credential",
        "Cryptocurrency-Wallet",
        "Cryptographic-Key",
        "Directory",
        "Domain-Name",
        "Email-Addr",
        "Email-Message",
        "Email-Mime-Part-Type",
        "Hostname",
        "ICCID",
        "IMEI",
        "IMSI",
        "IPv4-Addr",
        "IPv6-Addr",
        "Mac-Addr",
        "Media-Content",
        "Mutex",
        "Network-Traffic",
        "Payment-Card",
        "Persona",
        "Phone-Number",
        "Process",
        "SSH-Key",
        "Software",
        "StixFile",
        "Text",
        "Tracking-Number",
        "Url",
        "User-Account",
        "User-Agent",
        "Windows-Registry-Key",
        "Windows-Registry-Value-Type",
        "X509-Certificate",
        # Relationships and sightings
        "stix-core-relationship",
        "stix-sighting-relationship",
    }
)

# STIX type of the relationships produced by the backend STIX 2.0 converter,
# mapped to the abstract type listed in `_STIX_2_0_BACKEND_ENTITY_TYPES`.
_STIX_2_0_RELATIONSHIP_TYPES = {
    "relationship": "stix-core-relationship",
    "sighting": "stix-sighting-relationship",
}

# Raw GraphQL keys kept on the backend payload so that `prepare_export` can
# still add the related objects (author, markings, files, contained objects,
# data source, relationship source and target, security coverage results and
# coverage of a result) to the bundle.
# TODO(stix-2-0-migration): DELETE once the backend produces these objects,
# except `from` / `to`: they also leave out the source and target refs that
# the export access filter excludes, which the backend converter does not do.
# MOVE that rule to the backend first, do not delete them before.
_STIX_2_0_PRESERVED_KEYS = (
    "createdBy",
    "createdById",
    "objectMarking",
    "objectMarkingIds",
    "objectOrganization",
    "importFiles",
    "importFilesIds",
    "objects",
    "objectsIds",
    "dataSource",
    "dataSourceId",
    "from",
    "to",
    "results",
    "resultOf",
)

# Backend keys dropped because `prepare_export` rebuilds them from the
# preserved raw keys above, with the legacy rules (restricted author,
# no_custom_attributes, empty lists, embedded file content, contained objects
# filtered per container type, relationship source and target checked against
# the export access filter).
# TODO(stix-2-0-migration): DELETE together with `_STIX_2_0_PRESERVED_KEYS`
# (see the `from` / `to` exception there).
_STIX_2_0_REBUILT_KEYS = (
    "created_by_ref",
    "object_marking_refs",
    "x_opencti_granted_refs",
    "x_opencti_files",
    "object_refs",
    "x_mitre_data_source_ref",
    "x_opencti_created_by_ref",
    "source_ref",
    "target_ref",
    "sighting_of_ref",
    "where_sighted_refs",
)

# Nested refs that the backend outputs with another key or shape than the
# legacy export, per STIX type: backend key -> nested ref relationship type.
# `prepare_export` drops the backend key and rebuilds the legacy key from the
# nested refs, as the legacy export does (e.g. `values` inline objects become
# `values_refs`, and the referenced objects are added to the full bundle).
# TODO(stix-2-0-migration): this sets the export format, it is not legacy
# plumbing. MOVE it to the backend converter before deleting the legacy path:
# deleting it changes the format, and the import does not read
# `x_opencti_contains_refs` nor the inline `body_multipart`.
_STIX_2_0_LEGACY_NESTED_REF_KEYS = {
    "email-addr": {"belongs_to_ref": MultipleRefRelationship.BELONGS_TO.value},
    "email-message": {
        "body_multipart": MultipleRefRelationship.BODY_MULTIPART.value,
        "x_opencti_contains_refs": MultipleRefRelationship.CONTAINS.value,
    },
    "windows-registry-key": {"values": MultipleRefRelationship.VALUES.value},
}

# Nested refs that the backend outputs under another key than the legacy
# export: nested ref relationship type -> backend key, without its `_ref` /
# `_refs` suffix. The legacy export names the key after the relationship
# type (`object_covered_ref`), the backend uses the STIX key that the import
# reads (`covered_ref`).
_STIX_2_0_NESTED_REF_KEY_PREFIXES = {"object-covered": "covered"}

# Procedure nested ref relationship type -> key prefix of its ref in the export.
# `Procedure.to_stix_export` already carries these refs (`x_command_ref`,
# `x_source_refs`), resolved with the user's rights only, so `prepare_export`
# does not add the legacy keys but applies the export access filter to them.
# Observables are has-observable relationships: their `x_observable_refs` is
# built from a relationship lookup that already applies the access filter.
_PROCEDURE_NESTED_REF_KEYS = {
    "procedure-command": "x_command",
    "procedure-source": "x_source",
}

#: STIX Extension ID for OpenCTI custom Cyber Observables (SCO)
STIX_EXT_OCTI_SCO: str = "extension-definition--f93e2c80-4231-4f9a-af8b-95c9bd566a82"

#: STIX Extension ID for MITRE ATT&CK framework objects
STIX_EXT_MITRE: str = "extension-definition--322b8f77-262a-4cb8-a915-1e441e00329b"
PROCESSING_COUNT: int = 4
MAX_PROCESSING_COUNT: int = 100

IMPORT_PUSH_REF_DOMAIN_OBJECT_MUTATION = """
    mutation StixDomainObjectEditImportPushRef($id: ID!, $fileRef: FileRefInput!) {
        stixDomainObjectEdit(id: $id) {
            importPushRef(fileRef: $fileRef) {
                id
            }
        }
    }
"""
IMPORT_PUSH_REF_OBSERVABLE_MUTATION = """
    mutation StixCyberObservableEditImportPushRef($id: ID!, $fileRef: FileRefInput!) {
        stixCyberObservableEdit(id: $id) {
            importPushRef(fileRef: $fileRef) {
                id
            }
        }
    }
"""


def _env_bool(name: str, default: bool) -> bool:
    """Read a boolean flag from the environment; unknown values fall back to the default."""
    raw = os.getenv(name)
    if raw is None:
        return default
    value = raw.strip().lower()
    if value in ("1", "true", "yes", "on"):
        return True
    if value in ("0", "false", "no", "off"):
        return False
    return default


def _env_float(name: str, default: float, minimum: float) -> float:
    """Read a float tuning knob from the environment, tolerant to misconfiguration.

    A malformed value falls back to the default (no crash at import time), and the result is
    clamped to `minimum` so a bad value cannot produce negative sleeps.
    """
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    if not math.isfinite(value):
        return default
    return max(value, minimum)


# Missing-reference retry schedule.
# Default (flag off): legacy flat wait, random.uniform(1, 3) s before each retry.
# Opt-in (OPENCTI_MISSING_REF_RETRY_EXPONENTIAL=true): fast-first exponential with +-50%
# jitter. Most missing references are a short race (the referenced entity lands well under a
# second later), so the first retry comes quickly; later steps grow so the total wait budget
# stays ~7.5s and slow dependencies keep their chances. Delays (mean): 0.5s, 1s, 2s, 4s.
# Initial delay >= 0 (0 disables the wait); factor >= 1 (1 = constant delay).
MISSING_REF_RETRY_EXPONENTIAL: bool = _env_bool(
    "OPENCTI_MISSING_REF_RETRY_EXPONENTIAL", default=False
)
MISSING_REF_RETRY_INITIAL_DELAY: float = _env_float(
    "OPENCTI_MISSING_REF_RETRY_INITIAL_DELAY", default=0.5, minimum=0.0
)
MISSING_REF_RETRY_FACTOR: float = _env_float(
    "OPENCTI_MISSING_REF_RETRY_FACTOR", default=2.0, minimum=1.0
)


def missing_ref_retry_delay(attempt_index: int) -> float:
    """Seconds to wait before missing-reference retry number `attempt_index` (0-based).

    Legacy schedule unless MISSING_REF_RETRY_EXPONENTIAL is on, see the module constants.
    """
    if not MISSING_REF_RETRY_EXPONENTIAL:
        return round(random.uniform(1, 3), 2)
    base_delay = MISSING_REF_RETRY_INITIAL_DELAY * (
        MISSING_REF_RETRY_FACTOR**attempt_index
    )
    return round(random.uniform(base_delay * 0.5, base_delay * 1.5), 2)


MARKDOWN_EXPORT_FIELDS: Tuple[str, ...] = (
    "description",
    "x_opencti_description",
    "content",
)

meter = metrics.get_meter(__name__)
bundles_timeout_error_counter = meter.create_counter(
    name="opencti_bundles_timeout_error_counter",
    description="number of bundles in timeout error",
)
bundles_lock_error_counter = meter.create_counter(
    name="opencti_bundles_lock_error_counter",
    description="number of bundles in lock error",
)
bundles_missing_reference_error_counter = meter.create_counter(
    name="opencti_bundles_missing_reference_error_counter",
    description="number of bundles in missing reference error",
)
bundles_missing_reference_retry_attempt_counter = meter.create_counter(
    name="opencti_bundles_missing_reference_retry_attempt_counter",
    description="number of missing reference retries, by 1-based attempt number",
)
bundles_bad_gateway_error_counter = meter.create_counter(
    name="opencti_bundles_bad_gateway_error_counter",
    description="number of bundles in bad gateway error",
)
bundles_timed_out_error_counter = meter.create_counter(
    name="opencti_bundles_timed_out_error_counter",
    description="number of bundles in timed out error",
)
bundles_technical_error_counter = meter.create_counter(
    name="opencti_bundles_technical_error_counter",
    description="number of bundles in technical error",
)
bundles_success_counter = meter.create_counter(
    name="opencti_bundles_success_counter",
    description="number of bundles successfully processed",
)


class OpenCTIStix2:
    """Python API for Stix2 in OpenCTI.

    Handles conversion between STIX2 format and OpenCTI internal format,
    including import/export operations and bundle processing.

    :param opencti: OpenCTI API client instance
    :type opencti: OpenCTIApiClient
    """

    def __init__(self, opencti):
        """Initialize the OpenCTIStix2 helper.

        :param opencti: OpenCTI API client instance
        :type opencti: OpenCTIApiClient
        """
        self.opencti = opencti
        self.stix2_update = OpenCTIStix2Update(opencti)
        self.mapping_cache = LRUCache(maxsize=50000)
        self.mapping_cache_permanent = {}
        # Markings of the exported external reference files, as read from the
        # API, by STIX id
        self.export_file_marking_definitions = {}
        # STIX 2.0 marking definitions from the backend, by marking id and
        # modification date: the same markings are on most exported objects.
        self.stix_2_0_marking_definitions = LRUCache(maxsize=1000)

    def get_in_cache(self, data_id):
        """Get an item from the cache.

        :param data_id: ID of the data to retrieve
        :type data_id: str
        :return: Cached data or None if not found
        :rtype: dict or None
        """
        api_draft_id = self.opencti.get_draft_id()
        if data_id + api_draft_id in self.mapping_cache:
            return self.mapping_cache[data_id + api_draft_id]
        return None

    def set_in_cache(self, data_id, data):
        """Store an item in the cache.

        :param data_id: ID of the data to store
        :type data_id: str
        :param data: Data to cache
        :type data: dict
        """
        api_draft_id = self.opencti.get_draft_id()
        self.mapping_cache[data_id + api_draft_id] = data

    ######### UTILS
    # region utils
    def unknown_type(self, stix_object: Dict) -> None:
        """Log an error for unknown STIX object types.

        :param stix_object: STIX object with unknown type
        :type stix_object: Dict
        """
        self.opencti.app_logger.error(
            "Unknown object type, doing nothing...", {"type": stix_object["type"]}
        )

    def convert_markdown(self, text: str) -> str:
        """Convert input text to markdown style code annotation.

        :param text: Input text to convert
        :type text: str
        :return: Sanitized text with markdown style code annotation
        :rtype: str
        """
        if text is not None:
            # (.*?) → lazy match captures the content between the tags (shortest possible, so nested/adjacent pairs don't bleed into each other)
            # re.DOTALL → allows . to match newlines, so multi-line code content inside the tags still works
            # \1 in the replacement → puts the captured content back between the backticks
            return re.sub(r"<code>(.*?)</code>", r"`\1`", text, flags=re.DOTALL)
        else:
            return None

    @staticmethod
    def _extract_embedded_storage_path(
        uri: str,
        entity_type: Optional[str] = None,
        entity_id: Optional[str] = None,
    ) -> Optional[str]:
        if not isinstance(uri, str):
            return None

        def _normalize_embedded_path(path: str) -> Optional[str]:
            normalized_path = unquote(path).split("?", 1)[0].split("#", 1)[0]
            normalized_path = normalized_path.lstrip("/")
            if not normalized_path.startswith("embedded/"):
                return None
            # Relative markdown links such as embedded/file.png need entity context.
            if entity_type and entity_id:
                relative_tail = normalized_path[len("embedded/") :]
                expected_prefix = f"{entity_type}/{entity_id}/"
                # Only prefix single-segment paths (embedded/file.png).
                # If path already includes folders, keep it as-is.
                if "/" not in relative_tail and not relative_tail.startswith(
                    expected_prefix
                ):
                    normalized_path = f"embedded/{expected_prefix}{relative_tail}"
            return normalized_path

        normalized_uri = unquote(uri)
        parsed_uri = urlparse(normalized_uri)
        normalized_path = parsed_uri.path or normalized_uri

        direct_embedded_path = _normalize_embedded_path(normalized_path)
        if direct_embedded_path is not None:
            return direct_embedded_path

        return None

    def _rewrite_markdown_embedded_storage_images(
        self,
        markdown: str,
        entity_type: Optional[str] = None,
        entity_id: Optional[str] = None,
    ) -> str:
        if not isinstance(markdown, str):
            return markdown

        normalized_markdown = unquote(markdown)
        if "embedded/" not in normalized_markdown:
            return markdown

        embedded_data_uri_by_path: Dict[str, str] = {}

        def _replace_image(alt_text: str, url: str, full_match: str) -> str:
            embedded_storage_path = self._extract_embedded_storage_path(
                url,
                entity_type=entity_type,
                entity_id=entity_id,
            )
            if embedded_storage_path is None:
                return full_match

            guessed_mime_type = mimetypes.guess_type(embedded_storage_path)[0]

            if embedded_storage_path not in embedded_data_uri_by_path:
                storage_url = urljoin(
                    self.opencti.api_url.replace("graphql", ""),
                    f"storage/get/{embedded_storage_path}",
                )
                encoded_data = self.opencti.fetch_opencti_file(
                    storage_url,
                    binary=True,
                    serialize=True,
                )
                if not encoded_data:
                    # Some HTTP stacks reject raw spaces/special chars in path; retry with encoded path.
                    encoded_storage_path = quote(embedded_storage_path, safe="/")
                    encoded_storage_url = urljoin(
                        self.opencti.api_url.replace("graphql", ""),
                        f"storage/get/{encoded_storage_path}",
                    )
                    if encoded_storage_url != storage_url:
                        encoded_data = self.opencti.fetch_opencti_file(
                            encoded_storage_url,
                            binary=True,
                            serialize=True,
                        )
                if not encoded_data:
                    return full_match
                mime_type = (
                    guessed_mime_type
                    or mimetypes.guess_type(embedded_storage_path)[0]
                    or "application/octet-stream"
                )
                if not mime_type.startswith("image/"):
                    return full_match
                embedded_data_uri_by_path[embedded_storage_path] = (
                    f"data:{mime_type};base64,{encoded_data}"
                )

            return f"![{alt_text}]({embedded_data_uri_by_path[embedded_storage_path]})"

        return rewrite_markdown_images(markdown, _replace_image)

    def _rewrite_embedded_image_uris_for_export(self, entity: Dict) -> None:
        if not isinstance(entity, dict):
            return

        entity_type = entity.get("x_opencti_type") or entity.get("entity_type")
        entity_id = entity.get("x_opencti_id") or entity.get("id")

        for key in MARKDOWN_EXPORT_FIELDS:
            value = entity.get(key)
            if isinstance(value, str):
                entity[key] = self._rewrite_markdown_embedded_storage_images(
                    value,
                    entity_type=entity_type,
                    entity_id=entity_id,
                )

    def _rewrite_embedded_image_uris_in_bundle_for_export(self, bundle: Dict) -> None:
        if not isinstance(bundle, dict):
            return

        objects = bundle.get("objects")
        if not isinstance(objects, list):
            return

        for item in objects:
            self._rewrite_embedded_image_uris_for_export(item)

    def format_date(self, date: Any = None) -> str:
        """Convert multiple input date formats to OpenCTI style dates.

        :param date: Input date (datetime, date, str or None)
        :type date: Any
        :return: ISO 8601 formatted date string
        :rtype: str
        """
        if isinstance(date, datetime.datetime):
            date_value = date
        elif isinstance(date, datetime.date):
            date_value = datetime.datetime.combine(date, datetime.datetime.min.time())
        elif isinstance(date, str):
            try:
                date_value = dateutil.parser.parse(date)
            except (dateutil.parser.ParserError, TypeError, OverflowError) as e:
                raise ValueError(f"{e}: {date} does not contain a valid date string")
        else:
            date_value = datetime.datetime.now(tz=UTC)

        if not date_value.tzinfo:
            self.opencti.app_logger.info("No timezone found. Setting to UTC")
            date_value = date_value.replace(tzinfo=UTC)

        return date_value.isoformat(timespec="milliseconds").replace("+00:00", "Z")

    def filter_objects(self, uuids: List, objects: List) -> List:
        """Filter objects based on UUIDs.

        :param uuids: List of UUIDs to filter by
        :type uuids: list
        :param objects: List of objects to filter
        :type objects: list
        :return: List of filtered objects not in the uuids list
        :rtype: list
        """

        result = []
        if objects is not None:
            for item in objects:
                if "id" in item and item["id"] not in uuids:
                    result.append(item)
        return result

    def pick_aliases(self, stix_object: Dict) -> Optional[List]:
        """Check STIX2 object for multiple aliases and return a list.

        :param stix_object: Valid STIX2 object
        :type stix_object: Dict
        :return: List of aliases or None if no aliases found
        :rtype: list or None
        """

        # Add aliases
        if "x_opencti_aliases" in stix_object:
            return stix_object["x_opencti_aliases"]
        elif "x_mitre_aliases" in stix_object:
            return stix_object["x_mitre_aliases"]
        elif "x_amitt_aliases" in stix_object:
            return stix_object["x_amitt_aliases"]
        elif "aliases" in stix_object:
            return stix_object["aliases"]
        return None

    def import_bundle_from_file(
        self,
        file_path: str,
        update: bool = False,
        types: List = None,
    ) -> Optional[Tuple[list, list]]:
        """Import a STIX2 bundle from a file.

        :param file_path: Valid path to the file
        :type file_path: str
        :param update: Whether to force-merge entities that ambiguously match multiple
            existing records during creation, defaults to False. OpenCTI always upserts
            data by standard id/hash regardless of this flag; it only affects the rare
            case where a single incoming entity matches more than one existing entity.
        :type update: bool, optional
        :param types: List of STIX2 types to filter, defaults to None
        :type types: list, optional
        :return: Tuple of (imported objects, failed objects) or None if file not found
        :rtype: Tuple[list, list] or None
        """
        if not os.path.isfile(file_path):
            self.opencti.app_logger.error("The bundle file does not exist")
            return None
        with open(os.path.join(file_path), encoding="utf-8") as file:
            data = json.load(file)
        return self.import_bundle(data, update, types, None)

    def import_bundle_from_json(
        self,
        json_data: Union[str, bytes],
        update: bool = False,
        types: List = None,
        work_id: str = None,
        objects_max_refs: int = 0,
    ) -> Tuple[list, list]:
        """Import a STIX2 bundle from JSON data.

        :param json_data: JSON data as string or bytes
        :type json_data: str or bytes
        :param update: Whether to force-merge entities that ambiguously match multiple
            existing records during creation, defaults to False. OpenCTI always upserts
            data by standard id/hash regardless of this flag; it only affects the rare
            case where a single incoming entity matches more than one existing entity.
        :type update: bool, optional
        :param types: List of STIX2 types to filter, defaults to None
        :type types: list, optional
        :param work_id: Work ID for tracking import progress
        :type work_id: str, optional
        :param objects_max_refs: Maximum object references; rejects import if exceeded
        :type objects_max_refs: int, optional
        :return: Tuple of (imported objects, objects with too many dependencies)
        :rtype: Tuple[list, list]
        """
        data = json.loads(json_data)
        return self.import_bundle(data, update, types, work_id, objects_max_refs)

    def resolve_author(self, title: str) -> Optional[Identity]:
        """Resolve an author identity from a title string.

        :param title: Title to search for known author names
        :type title: str
        :return: Identity object if author found, None otherwise
        :rtype: Identity or None
        """
        if "fireeye" in title.lower() or "mandiant" in title.lower():
            return self.get_author("FireEye")
        if "eset" in title.lower():
            return self.get_author("ESET")
        if "dragos" in title.lower():
            return self.get_author("Dragos")
        if "us-cert" in title.lower():
            return self.get_author("US-CERT")
        if (
            "unit 42" in title.lower()
            or "unit42" in title.lower()
            or "palo alto" in title.lower()
        ):
            return self.get_author("Palo Alto Networks")
        if "accenture" in title.lower():
            return self.get_author("Accenture")
        if "symantec" in title.lower():
            return self.get_author("Symantec")
        if "trendmicro" in title.lower() or "trend micro" in title.lower():
            return self.get_author("Trend Micro")
        if "mcafee" in title.lower():
            return self.get_author("McAfee")
        if "crowdstrike" in title.lower():
            return self.get_author("CrowdStrike")
        if "securelist" in title.lower() or "kaspersky" in title.lower():
            return self.get_author("Kaspersky")
        if "f-secure" in title.lower():
            return self.get_author("F-Secure")
        if "checkpoint" in title.lower():
            return self.get_author("CheckPoint")
        if "talos" in title.lower():
            return self.get_author("Cisco Talos")
        if "secureworks" in title.lower():
            return self.get_author("Dell SecureWorks")
        if "microsoft" in title.lower():
            return self.get_author("Microsoft")
        if "mitre att&ck" in title.lower():
            return self.get_author("The MITRE Corporation")
        return None

    def get_author(self, name: str) -> Identity:
        """Get or create an author identity by name.

        :param name: Name of the author organization
        :type name: str
        :return: Identity object for the author
        :rtype: Identity
        """
        name_in_cache = self.get_in_cache(name)
        if name_in_cache is not None:
            return name_in_cache
        else:
            author = self.opencti.identity.create(
                type="Organization",
                name=name,
                description="",
            )
            self.set_in_cache(name, author)
            return author

    def extract_embedded_relationships(
        self, stix_object: Dict, types: List = None
    ) -> Dict:
        """Extract embedded relationship objects from a STIX2 entity.

        :param stix_object: Valid STIX2 object
        :type stix_object: Dict
        :param types: List of STIX2 types to filter, defaults to None
        :type types: list, optional
        :return: Dictionary containing embedded relationships and references
        :rtype: dict
        """

        # Created By Ref
        created_by_id = NOT_PROVIDED
        if "created_by_ref" in stix_object:
            created_by_id = stix_object["created_by_ref"]
        elif "x_opencti_created_by_ref" in stix_object:
            created_by_id = stix_object["x_opencti_created_by_ref"]
        elif (
            self.opencti.get_attribute_in_extension("created_by_ref", stix_object)
            is not None
        ):
            created_by_id = self.opencti.get_attribute_in_extension(
                "created_by_ref", stix_object
            )
        # Object Marking Refs
        object_marking_ids = (
            stix_object["object_marking_refs"]
            if "object_marking_refs" in stix_object
            else None
        )

        # Open vocabularies
        object_open_vocabularies = {}
        if self.mapping_cache_permanent.get("vocabularies_definition_fields") is None:
            self.mapping_cache_permanent["vocabularies_definition_fields"] = []
            query = """
                    query getVocabCategories {
                      vocabularyCategories {
                        key
                        entity_types
                        fields{
                          key
                          required
                          multiple
                        }
                      }
                    }
                """
            result = self.opencti.query(query)
            for category in result["data"]["vocabularyCategories"]:
                for field in category["fields"]:
                    self.mapping_cache_permanent[
                        "vocabularies_definition_fields"
                    ].append(
                        {
                            "key": field["key"],
                            "required": field["required"],
                            "multiple": field["multiple"],
                            "category": category["key"],
                            "entity_types": category["entity_types"],
                        }
                    )

        # Open vocabulary field keys can exist on multiple entity types (for example: `roles`).
        # We only resolve vocabularies for the current object entity type to avoid overriding
        # values with unrelated categories.
        stix_object_entity_type = (
            stix_object.get("x_opencti_type")
            or self.opencti.get_attribute_in_extension("type", stix_object)
            or stix_object.get("type")
        )
        normalized_stix_object_entity_type = (
            stix_object_entity_type.lower()
            if isinstance(stix_object_entity_type, str)
            else None
        )

        vocabulary_fields = [
            field
            for field in self.mapping_cache_permanent["vocabularies_definition_fields"]
            if field["key"] in stix_object
            and (
                normalized_stix_object_entity_type
                in [entity_type.lower() for entity_type in field["entity_types"]]
                or not field["entity_types"]
            )
        ]

        if vocabulary_fields:
            for f in vocabulary_fields:
                value = stix_object.get(f["key"])
                if value is None:
                    continue
                if hasattr(value, "__len__") and len(value) == 0:
                    continue
                if isinstance(stix_object.get(f["key"]), list):
                    object_open_vocabularies[f["key"]] = []
                    for vocab in stix_object[f["key"]]:
                        resolved_vocab = (
                            self.opencti.vocabulary.read_or_create_unchecked_with_cache(
                                vocab, self.mapping_cache_permanent, field=f
                            )
                        )
                        if resolved_vocab is not None:
                            object_open_vocabularies[f["key"]].append(
                                resolved_vocab["name"]
                            )
                else:
                    resolved_vocab = (
                        self.opencti.vocabulary.read_or_create_unchecked_with_cache(
                            stix_object[f["key"]], self.mapping_cache_permanent, field=f
                        )
                    )
                    if resolved_vocab is not None:
                        object_open_vocabularies[f["key"]] = resolved_vocab["name"]

        # Object Labels
        object_label_ids = []
        if (
            "labels" not in stix_object
            and self.opencti.get_attribute_in_extension("labels", stix_object)
            is not None
        ):
            stix_object["labels"] = self.opencti.get_attribute_in_extension(
                "labels", stix_object
            )
        # Labels can sit in several locations at once (for example after a
        # playbook deep-merges two versions of an object): read them all.
        for label, color in self._collect_labels(stix_object):
            label_key = "label_" + label
            label_in_cache = self.get_in_cache(label_key)
            if label_in_cache is not None:
                label_data = label_in_cache
            elif color is not None:
                # Fail in label creation is allowed
                label_data = self.opencti.label.read_or_create_unchecked(
                    value=label, color=color
                )
            else:
                # Fail in label creation is allowed
                label_data = self.opencti.label.read_or_create_unchecked(value=label)
            if label_data is not None:
                self.set_in_cache(label_key, label_data)
                if label_data["id"] not in object_label_ids:
                    object_label_ids.append(label_data["id"])
        # Kill Chain Phases
        kill_chain_phases_ids = []
        if (
            "kill_chain_phases" not in stix_object
            and self.opencti.get_attribute_in_extension(
                "kill_chain_phases", stix_object
            )
            is not None
        ):
            stix_object["kill_chain_phases"] = self.opencti.get_attribute_in_extension(
                "kill_chain_phases", stix_object
            )
        if (
            "kill_chain_phases" in stix_object
            and stix_object["kill_chain_phases"] is not None
        ):
            for kill_chain_phase in stix_object["kill_chain_phases"]:
                kill_chain_phase_key = (
                    kill_chain_phase["kill_chain_name"] + kill_chain_phase["phase_name"]
                )
                kill_chain_phase_in_cache = self.get_in_cache(kill_chain_phase_key)
                if kill_chain_phase_in_cache is not None:
                    kill_chain_phase = kill_chain_phase_in_cache
                else:
                    if (
                        "x_opencti_order" not in kill_chain_phase
                        and self.opencti.get_attribute_in_extension(
                            "order", kill_chain_phase
                        )
                        is not None
                    ):
                        kill_chain_phase["x_opencti_order"] = (
                            self.opencti.get_attribute_in_extension(
                                "order", kill_chain_phase
                            )
                        )
                    kill_chain_phase = self.opencti.kill_chain_phase.create(
                        kill_chain_name=kill_chain_phase["kill_chain_name"],
                        phase_name=kill_chain_phase["phase_name"],
                        x_opencti_order=(
                            kill_chain_phase["x_opencti_order"]
                            if "x_opencti_order" in kill_chain_phase
                            else 0
                        ),
                        stix_id=(
                            kill_chain_phase["id"] if "id" in kill_chain_phase else None
                        ),
                    )
                    kill_chain_phase_cache_data = {
                        "id": kill_chain_phase["id"],
                        "type": kill_chain_phase["entity_type"],
                    }
                    self.set_in_cache(kill_chain_phase_key, kill_chain_phase_cache_data)
                kill_chain_phases_ids.append(kill_chain_phase["id"])
        elif (
            "x_opencti_kill_chain_phases" in stix_object
            and stix_object["x_opencti_kill_chain_phases"] is not None
        ):
            for kill_chain_phase in stix_object["x_opencti_kill_chain_phases"]:
                kill_chain_phase_key = (
                    kill_chain_phase["kill_chain_name"] + kill_chain_phase["phase_name"]
                )
                kill_chain_phase_in_cache = self.get_in_cache(kill_chain_phase_key)
                if kill_chain_phase_in_cache is not None:
                    kill_chain_phase = kill_chain_phase_in_cache
                else:
                    if (
                        "x_opencti_order" not in kill_chain_phase
                        and self.opencti.get_attribute_in_extension(
                            "order", kill_chain_phase
                        )
                        is not None
                    ):
                        kill_chain_phase["x_opencti_order"] = (
                            self.opencti.get_attribute_in_extension(
                                "order", kill_chain_phase
                            )
                        )
                    kill_chain_phase = self.opencti.kill_chain_phase.create(
                        kill_chain_name=kill_chain_phase["kill_chain_name"],
                        phase_name=kill_chain_phase["phase_name"],
                        x_opencti_order=(
                            kill_chain_phase["x_opencti_order"]
                            if "x_opencti_order" in kill_chain_phase
                            else 0
                        ),
                        stix_id=(
                            kill_chain_phase["id"] if "id" in kill_chain_phase else None
                        ),
                    )
                    kill_chain_phase_cache_data = {
                        "id": kill_chain_phase["id"],
                        "type": kill_chain_phase["entity_type"],
                    }
                    self.set_in_cache(kill_chain_phase_key, kill_chain_phase_cache_data)
                kill_chain_phases_ids.append(kill_chain_phase["id"])
        # Object refs
        object_refs_ids = (
            stix_object["object_refs"] if "object_refs" in stix_object else []
        )
        # External References
        reports = {}
        external_references_ids = []
        if (
            "external_references" not in stix_object
            and self.opencti.get_attribute_in_extension(
                "external_references", stix_object
            )
            is not None
        ):
            stix_object["external_references"] = (
                self.opencti.get_attribute_in_extension(
                    "external_references", stix_object
                )
            )
        # External references can sit in several locations at once: read them
        # all and keep each reference once (same generated id).
        seen_external_reference_ids = set()
        extension_refs = self.opencti.get_attribute_in_extension(
            "external_references", stix_object
        )
        standard_external_references = []
        for location in (stix_object.get("external_references"), extension_refs):
            standard_external_references.extend(location or [])
        if len(standard_external_references) > 0:
            for external_reference in standard_external_references:
                try:
                    url = (
                        external_reference["url"]
                        if "url" in external_reference
                        else None
                    )
                    source_name = (
                        external_reference["source_name"]
                        if "source_name" in external_reference
                        else None
                    )
                    external_id = (
                        external_reference["external_id"]
                        if "external_id" in external_reference
                        else None
                    )
                    generated_ref_id = self.opencti.external_reference.generate_id(
                        url, source_name, external_id
                    )
                    if (
                        generated_ref_id is None
                        or generated_ref_id in seen_external_reference_ids
                    ):
                        continue
                    else:
                        seen_external_reference_ids.add(generated_ref_id)
                        # Collect files for external reference
                        ext_ref_files = []
                        if "x_opencti_files" in external_reference:
                            ext_ref_files.extend(external_reference["x_opencti_files"])
                        if (
                            self.opencti.get_attribute_in_extension(
                                "files", external_reference
                            )
                            is not None
                        ):
                            ext_ref_files.extend(
                                self.opencti.get_attribute_in_extension(
                                    "files", external_reference
                                )
                            )

                        # Prepare all files for upload during creation
                        files_to_upload = []
                        files_markings = []
                        no_trigger_import = []
                        embedded_flags = []
                        for file_obj in ext_ref_files:
                            data = None
                            if "data" in file_obj:
                                data = base64.b64decode(file_obj["data"])
                            if data is not None:
                                files_to_upload.append(
                                    self.opencti.file(
                                        file_obj["name"],
                                        data,
                                        file_obj.get(
                                            "mime_type", "application/octet-stream"
                                        ),
                                    )
                                )
                                files_markings.append(
                                    file_obj.get("object_marking_refs", None)
                                )
                                no_trigger_import.append(
                                    file_obj.get("no_trigger_import", False)
                                )
                                embedded_flags.append(file_obj.get("embedded", False))

                        # Create external reference with all files attached
                        external_reference_id = self.opencti.external_reference.create(
                            source_name=source_name,
                            url=url,
                            external_id=external_id,
                            description=(
                                external_reference["description"]
                                if "description" in external_reference
                                else None
                            ),
                            files=files_to_upload if files_to_upload else None,
                            filesMarkings=files_markings if files_markings else None,
                            noTriggerImport=(
                                no_trigger_import if no_trigger_import else None
                            ),
                            embedded=embedded_flags if embedded_flags else None,
                        )["id"]

                    external_references_ids.append(external_reference_id)
                    if stix_object["type"] in [
                        "threat-actor",
                        "intrusion-set",
                        "campaign",
                        "incident",
                        "malware",
                        "relationship",
                    ] and (
                        types is not None and "external-reference-as-report" in types
                    ):
                        # Add a corresponding report
                        # Extract date
                        published = OpenCTIStix2Utils.guess_past_date(
                            external_reference["description"]
                            if "description" in external_reference
                            else source_name
                        )
                        if published is None:
                            published = (
                                EPOCH + datetime.timedelta(seconds=1)
                            ).strftime("%Y-%m-%dT%H:%M:%SZ")

                        if "mitre" in source_name and "name" in stix_object:
                            title = "[MITRE ATT&CK] " + stix_object["name"]
                            if "modified" in stix_object:
                                published = stix_object["modified"]
                        elif "amitt" in source_name and "name" in stix_object:
                            title = "[AM!TT] " + stix_object["name"]
                            if "modified" in stix_object:
                                published = stix_object["modified"]
                        else:
                            title = source_name

                        if "external_id" in external_reference:
                            title = (
                                title
                                + " ("
                                + str(external_reference["external_id"])
                                + ")"
                            )
                        marking_tlp_clear = self.get_in_cache("marking_tlpclear")
                        if marking_tlp_clear is not None:
                            object_marking_ref_result = marking_tlp_clear
                        else:
                            object_marking_ref_result = (
                                self.opencti.marking_definition.read(
                                    filters={
                                        "mode": "and",
                                        "filters": [
                                            {
                                                "key": "definition_type",
                                                "values": ["TLP"],
                                            },
                                            {
                                                "key": "definition",
                                                "values": ["TLP:CLEAR"],
                                            },
                                        ],
                                        "filterGroups": [],
                                    }
                                )
                            )
                            self.set_in_cache(
                                "marking_tlpclear",
                                {"id": object_marking_ref_result["id"]},
                            )

                        author = self.resolve_author(title)
                        report = self.opencti.report.create(
                            id=self.opencti.report.generate_fixed_fake_id(
                                title, published
                            ),
                            name=title,
                            createdBy=author["id"] if author is not None else None,
                            objectMarking=[object_marking_ref_result["id"]],
                            externalReferences=[external_reference_id],
                            description=(
                                external_reference["description"]
                                if "description" in external_reference
                                else ""
                            ),
                            report_types="threat-report",
                            published=published,
                            update=True,
                        )
                        reports[external_reference_id] = report
                except Exception:
                    self.opencti.app_logger.warning(
                        "Cannot generate external reference"
                    )
        if (
            "x_opencti_external_references" in stix_object
            and stix_object["x_opencti_external_references"] is not None
        ):
            for external_reference in stix_object["x_opencti_external_references"]:
                url = external_reference["url"] if "url" in external_reference else None
                source_name = (
                    external_reference["source_name"]
                    if "source_name" in external_reference
                    else None
                )
                external_id = (
                    external_reference["external_id"]
                    if "external_id" in external_reference
                    else None
                )
                generated_ref_id = self.opencti.external_reference.generate_id(
                    url, source_name, external_id
                )
                if (
                    generated_ref_id is None
                    or generated_ref_id in seen_external_reference_ids
                ):
                    continue
                else:
                    seen_external_reference_ids.add(generated_ref_id)
                    # Collect files from both x_opencti_files and extension
                    all_files = []
                    if "x_opencti_files" in external_reference:
                        all_files.extend(external_reference["x_opencti_files"])
                    if (
                        self.opencti.get_attribute_in_extension(
                            "files", external_reference
                        )
                        is not None
                    ):
                        all_files.extend(
                            self.opencti.get_attribute_in_extension(
                                "files", external_reference
                            )
                        )

                    # Prepare all files for direct upload during creation
                    files_to_upload = []
                    files_markings = []
                    no_trigger_import = []
                    embedded_flags = []
                    for file_obj in all_files:
                        data = None
                        if "data" in file_obj:
                            data = base64.b64decode(file_obj["data"])
                        if data is not None:
                            files_to_upload.append(
                                self.opencti.file(
                                    file_obj["name"],
                                    data,
                                    file_obj.get(
                                        "mime_type", "application/octet-stream"
                                    ),
                                )
                            )
                            files_markings.append(
                                file_obj.get("object_marking_refs", None)
                            )
                            no_trigger_import.append(
                                file_obj.get("no_trigger_import", False)
                            )
                            embedded_flags.append(file_obj.get("embedded", False))

                    external_reference_id = self.opencti.external_reference.create(
                        source_name=source_name,
                        url=url,
                        external_id=external_id,
                        description=(
                            external_reference["description"]
                            if "description" in external_reference
                            else None
                        ),
                        files=files_to_upload if files_to_upload else None,
                        filesMarkings=files_markings if files_markings else None,
                        noTriggerImport=(
                            no_trigger_import if no_trigger_import else None
                        ),
                        embedded=embedded_flags if embedded_flags else None,
                    )["id"]

                external_references_ids.append(external_reference_id)
        # Granted refs
        granted_refs_ids = []
        if (
            "x_opencti_granted_refs" not in stix_object
            and self.opencti.get_attribute_in_extension("granted_refs", stix_object)
            is not None
        ):
            granted_refs_ids = self.opencti.get_attribute_in_extension(
                "granted_refs", stix_object
            )
        elif (
            "x_opencti_granted_refs" in stix_object
            and stix_object["x_opencti_granted_refs"] is not None
        ):
            granted_refs_ids = stix_object["x_opencti_granted_refs"]
        # Sample refs
        sample_refs_ids = (
            stix_object["sample_refs"] if "sample_refs" in stix_object else []
        )

        return {
            "created_by": created_by_id,
            "object_marking": object_marking_ids,
            "object_label": object_label_ids,
            "open_vocabs": object_open_vocabularies,
            "kill_chain_phases": kill_chain_phases_ids,
            "object_refs": object_refs_ids,
            "granted_refs": granted_refs_ids,
            "sample_refs": sample_refs_ids,
            "external_references": external_references_ids,
            "reports": reports,
        }

    def _collect_labels(self, stix_object):
        """Collect the labels of a STIX object from every location, without duplicates.

        Reads the top-level ``labels``, the ``labels`` of the OpenCTI extension,
        ``x_opencti_labels`` and ``x_opencti_tags``, in this order. A label found
        in several locations is kept once; the color of an ``x_opencti_tags``
        entry is kept for it.

        :param stix_object: the STIX object
        :type stix_object: dict
        :return: list of (label value, color or None) tuples, in reading order
        :rtype: list
        """
        colors = {}

        def add(value, color=None):
            if value is None:
                return
            if value not in colors or (colors[value] is None and color is not None):
                colors[value] = color

        extension_labels = self.opencti.get_attribute_in_extension(
            "labels", stix_object
        )
        for location in (
            stix_object.get("labels"),
            extension_labels,
            stix_object.get("x_opencti_labels"),
        ):
            for label in location or []:
                add(label)
        for tag in stix_object.get("x_opencti_tags") or []:
            add(tag.get("value"), tag.get("color"))
        return list(colors.items())

    # Please use get_reader instead of this definition
    def get_readers(self):
        """Get a dictionary mapping entity types to their read methods.

        :return: Dictionary mapping entity types to read functions
        :rtype: dict
        """
        return {
            "Attack-Pattern": self.opencti.attack_pattern.read,
            "Campaign": self.opencti.campaign.read,
            "Case-Incident": self.opencti.case_incident.read,
            "Case-Rfi": self.opencti.case_rfi.read,
            "Case-Rft": self.opencti.case_rft.read,
            "Channel": self.opencti.channel.read,
            "Course-Of-Action": self.opencti.course_of_action.read,
            "Data-Component": self.opencti.data_component.read,
            "Data-Source": self.opencti.data_source.read,
            "Event": self.opencti.event.read,
            "External-Reference": self.opencti.external_reference.read,
            "Feedback": self.opencti.feedback.read,
            "Grouping": self.opencti.grouping.read,
            "Incident": self.opencti.incident.read,
            "Identity": self.opencti.identity.read,
            "Indicator": self.opencti.indicator.read,
            "Infrastructure": self.opencti.infrastructure.read,
            "Intrusion-Set": self.opencti.intrusion_set.read,
            "Kill-Chain-Phase": self.opencti.kill_chain_phase.read,
            "Label": self.opencti.label.read,
            "Location": self.opencti.location.read,
            "Language": self.opencti.language.read,
            "Malware": self.opencti.malware.read,
            "Malware-Analysis": self.opencti.malware_analysis.read,
            "Marking-Definition": self.opencti.marking_definition.read,
            "Narrative": self.opencti.narrative.read,
            "Note": self.opencti.note.read,
            "Observed-Data": self.opencti.observed_data.read,
            "Opinion": self.opencti.opinion.read,
            "Report": self.opencti.report.read,
            "Stix-Core-Object": self.opencti.stix_core_object.read,
            "Stix-Cyber-Observable": self.opencti.stix_cyber_observable.read,
            "Stix-Domain-Object": self.opencti.stix_domain_object.read,
            "stix-core-relationship": self.opencti.stix_core_relationship.read,
            "stix-sighting-relationship": self.opencti.stix_sighting_relationship.read,
            "stix-nested-relationship": self.opencti.stix_nested_ref_relationship.read,
            "Task": self.opencti.task.read,
            "Threat-Actor": self.opencti.threat_actor.read,
            "Threat-Actor-Group": self.opencti.threat_actor_group.read,
            "Threat-Actor-Individual": self.opencti.threat_actor_individual.read,
            "Tool": self.opencti.tool.read,
            "Vocabulary": self.opencti.vocabulary.read,
            "Vulnerability": self.opencti.vulnerability.read,
            "Security-Coverage": self.opencti.security_coverage.read,
            "Security-Coverage-Result": self.opencti.security_coverage_result.read,
            "Procedure": self.opencti.procedure.read,
        }

    def get_reader(self, entity_type: str):
        """Get the appropriate reader function for a given entity type.

        :param entity_type: Type of the entity
        :type entity_type: str
        :return: Reader function for the entity type
        :rtype: callable or None
        """
        # Map types
        if entity_type == "StixFile":
            entity_type = "File"
        if IdentityTypes.has_value(entity_type):
            entity_type = "Identity"
        if LocationTypes.has_value(entity_type):
            entity_type = "Location"
        if entity_type == "Container":
            entity_type = "Stix-Domain-Object"
        if StixCyberObservableTypes.has_value(entity_type):
            entity_type = "Stix-Cyber-Observable"

        readers = self.get_readers()
        return readers.get(
            entity_type, lambda **kwargs: self.unknown_type({"type": entity_type})
        )

    # endregion

    def get_stix_helper(self):
        """Get a dictionary mapping STIX types to their helper functions.

        :return: Dictionary mapping STIX types to generate_id functions
        :rtype: dict
        """
        # Import
        return {
            # entities
            "attack-pattern": self.opencti.attack_pattern,
            "campaign": self.opencti.campaign,
            "note": self.opencti.note,
            "observed-data": self.opencti.observed_data,
            "opinion": self.opencti.opinion,
            "report": self.opencti.report,
            "course-of-action": self.opencti.course_of_action,
            "identity": self.opencti.identity,
            "infrastructure": self.opencti.infrastructure,
            "intrusion-set": self.opencti.intrusion_set,
            "location": self.opencti.location,
            "malware": self.opencti.malware,
            "threat-actor": self.opencti.threat_actor,
            "tool": self.opencti.tool,
            "vulnerability": self.opencti.vulnerability,
            "incident": self.opencti.incident,
            "x-opencti-incident": self.opencti.incident,
            "marking-definition": self.opencti.marking_definition,
            "case-rfi": self.opencti.case_rfi,
            "x-opencti-case-rfi": self.opencti.case_rfi,
            "case-rft": self.opencti.case_rft,
            "x-opencti-case-rft": self.opencti.case_rft,
            "case-incident": self.opencti.case_incident,
            "x-opencti-case-incident": self.opencti.case_incident,
            "feedback": self.opencti.feedback,
            "x-opencti-feedback": self.opencti.feedback,
            "channel": self.opencti.channel,
            "data-component": self.opencti.data_component,
            "x-mitre-data-component": self.opencti.data_component,
            "data-source": self.opencti.data_source,
            "x-mitre-data-source": self.opencti.data_source,
            "event": self.opencti.event,
            "grouping": self.opencti.grouping,
            "indicator": self.opencti.indicator,
            "language": self.opencti.language,
            "malware-analysis": self.opencti.malware_analysis,
            "narrative": self.opencti.narrative,
            "task": self.opencti.task,
            "x-opencti-task": self.opencti.task,
            "security-coverage": self.opencti.security_coverage,
            "security-coverage-result": self.opencti.security_coverage_result,
            "x-opencti-procedure": self.opencti.procedure,
            "x-procedure": self.opencti.procedure,
            "vocabulary": self.opencti.vocabulary,
            # relationships
            "relationship": self.opencti.stix_core_relationship,
            "sighting": self.opencti.stix_sighting_relationship,
        }

    def get_internal_helper(self):
        """Get a dictionary mapping internal types to their helper functions.

        :return: Dictionary mapping internal types to generate_id functions
        :rtype: dict
        """
        # Import
        return {
            "user": self.opencti.user,
            "group": self.opencti.group,
            "capability": self.opencti.capability,
            "role": self.opencti.role,
            "settings": self.opencti.settings,
            "work": self.opencti.work,
            "deleteoperation": self.opencti.trash,
            "draftworkspace": self.opencti.draft,
            "playbook": self.opencti.playbook,
            "workspace": self.opencti.workspace,
            "publicdashboard": self.opencti.public_dashboard,
            "notification": self.opencti.notification,
            "internalfile": self.opencti.internal_file,
        }

    def generate_standard_id_from_stix(self, data):
        """Generate a standard ID from STIX data.

        :param data: STIX data dictionary
        :type data: dict
        :return: Generated standard ID or None
        :rtype: str or None
        """
        stix_helpers = self.get_stix_helper()
        helper = stix_helpers.get(data["type"])
        return helper.generate_id_from_data(data)

    # region import
    def import_object(
        self, stix_object: Dict, update: bool = False, types: List = None
    ) -> Optional[List]:
        """Import a STIX2 object into OpenCTI.

        :param stix_object: Valid STIX2 object to import
        :type stix_object: Dict
        :param update: Whether to force-merge entities that ambiguously match multiple
            existing records during creation, defaults to False. OpenCTI always upserts
            data by standard id/hash regardless of this flag; it only affects the rare
            case where a single incoming entity matches more than one existing entity.
        :type update: bool, optional
        :param types: List of STIX2 types to filter, defaults to None
        :type types: list, optional
        :return: List of imported STIX2 objects or None on failure
        :rtype: list or None
        """

        self.opencti.app_logger.info(
            "Importing an object",
            {"type": stix_object["type"], "id": stix_object["id"]},
        )

        # Extract
        embedded_relationships = self.extract_embedded_relationships(stix_object, types)
        created_by_id = embedded_relationships["created_by"]
        object_marking_ids = embedded_relationships["object_marking"]
        object_label_ids = embedded_relationships["object_label"]
        open_vocabs = embedded_relationships["open_vocabs"]
        granted_refs_ids = embedded_relationships["granted_refs"]
        kill_chain_phases_ids = embedded_relationships["kill_chain_phases"]
        object_refs_ids = embedded_relationships["object_refs"]
        external_references_ids = embedded_relationships["external_references"]
        reports = embedded_relationships["reports"]
        sample_refs_ids = embedded_relationships["sample_refs"]

        # Extract files
        x_opencti_files = []
        if "x_opencti_files" in stix_object:
            x_opencti_files.extend(stix_object["x_opencti_files"])
        if self.opencti.get_attribute_in_extension("files", stix_object) is not None:
            x_opencti_files.extend(
                self.opencti.get_attribute_in_extension("files", stix_object)
            )

        # Prepare all files for direct upload during creation
        files_to_upload = []
        files_markings = []
        no_trigger_import = []
        embedded_flags = []
        staged_sync_files = []
        for file_obj in x_opencti_files:
            data = None
            if "data" in file_obj:
                data = base64.b64decode(file_obj["data"])
            if data is not None:
                files_to_upload.append(
                    self.opencti.file(
                        file_obj["name"],
                        data,
                        file_obj.get("mime_type", "application/octet-stream"),
                    )
                )
                files_markings.append(file_obj.get("object_marking_refs", None))
                no_trigger_import.append(file_obj.get("no_trigger_import", False))
                embedded_flags.append(file_obj.get("embedded", False))
            elif "x_opencti_storage_key" in file_obj:
                staged_sync_files.append(file_obj)

        # Extract all custom properties
        custom_field_values = self.extract_custom_field_values(stix_object)

        # Extra
        extras = {
            "created_by_id": created_by_id,
            "object_marking_ids": object_marking_ids,
            "object_label_ids": object_label_ids,
            "open_vocabs": open_vocabs,
            "granted_refs_ids": granted_refs_ids,
            "kill_chain_phases_ids": kill_chain_phases_ids,
            "object_ids": object_refs_ids,
            "external_references_ids": external_references_ids,
            "reports": reports,
            "sample_ids": sample_refs_ids,
            "files": files_to_upload if files_to_upload else None,
            "filesMarkings": files_markings if files_markings else None,
            "noTriggerImport": no_trigger_import if no_trigger_import else None,
            "embedded": embedded_flags if embedded_flags else None,
            "custom_field_values": custom_field_values,
        }

        stix_helper = self.get_stix_helper().get(stix_object["type"])
        if stix_helper:
            stix_object_results = stix_helper.import_from_stix2(
                stixObject=stix_object, extras=extras, update=update
            )
        else:
            stix_object_results = None
            self.opencti.app_logger.error(
                "Unknown object type, doing nothing...", {"type": stix_object["type"]}
            )

        if stix_object_results is None:
            return None

        if not isinstance(stix_object_results, list):
            stix_object_results = [stix_object_results]

        for stix_object_result in stix_object_results:
            self.set_in_cache(
                stix_object["id"],
                {
                    "id": stix_object_result["id"],
                    "type": stix_object_result["entity_type"],
                    "observables": (
                        stix_object_result["observables"]
                        if "observables" in stix_object_result
                        else []
                    ),
                },
            )
            self.set_in_cache(
                stix_object_result["id"],
                {
                    "id": stix_object_result["id"],
                    "type": stix_object_result["entity_type"],
                    "observables": (
                        stix_object_result["observables"]
                        if "observables" in stix_object_result
                        else []
                    ),
                },
            )
            # Add reports from external references
            for external_reference_id in external_references_ids:
                if external_reference_id in reports:
                    self.opencti.report.add_stix_object_or_stix_relationship(
                        id=reports[external_reference_id]["id"],
                        stixObjectOrStixRelationshipId=stix_object_result["id"],
                    )
        # A staged file is consumed by its first copy, so attach it to one entity only.
        if len(stix_object_results) > 0:
            self._import_staged_sync_files(
                IMPORT_PUSH_REF_DOMAIN_OBJECT_MUTATION,
                stix_object_results[0]["id"],
                staged_sync_files,
            )
        return stix_object_results

    def _import_staged_sync_files(
        self, mutation: str, entity_id: str, staged_sync_files: List[Dict]
    ) -> None:
        """Attach files a synchronizer staged in storage, through importPushRef.

        :param mutation: the importPushRef mutation of the entity's edit group
        :type mutation: str
        :param entity_id: the id of the imported entity
        :type entity_id: str
        :param staged_sync_files: file entries carrying x_opencti_storage_key
        :type staged_sync_files: List[Dict]
        """
        if not staged_sync_files:
            return
        if self.opencti.sync_id is None:
            self.opencti.app_logger.error(
                "Cannot attach staged sync files without a sync id",
                {
                    "id": entity_id,
                    "files_count": len(staged_sync_files),
                },
            )
            return
        first_refusal = None
        for staged_sync_file in staged_sync_files:
            file_ref = {
                "sync_id": self.opencti.sync_id,
                "storage_key": staged_sync_file["x_opencti_storage_key"],
                "name": staged_sync_file["name"],
                "mime_type": staged_sync_file.get("mime_type"),
                "version": staged_sync_file.get("version"),
                "file_markings": staged_sync_file.get("object_marking_refs"),
                "no_trigger_import": staged_sync_file.get("no_trigger_import", False),
                "embedded": staged_sync_file.get("embedded", False),
            }
            try:
                self.opencti.query(mutation, {"id": entity_id, "fileRef": file_ref})
            except ValueError as error:
                # A refused file must not keep the entity's other staged files out
                is_refusal = ERROR_TYPE_FUNCTIONAL in str(error)
                if not is_refusal:
                    raise
                if first_refusal is None:
                    first_refusal = error
        if first_refusal is not None:
            raise first_refusal

    def import_observable(
        self, stix_object: Dict, update: bool = False, types: List = None
    ) -> None:
        """Import a STIX cyber observable into OpenCTI.

        :param stix_object: Valid STIX2 cyber observable object
        :type stix_object: Dict
        :param update: Whether to force-merge entities that ambiguously match multiple
            existing records during creation, defaults to False. OpenCTI always upserts
            data by standard id/hash regardless of this flag; it only affects the rare
            case where a single incoming entity matches more than one existing entity.
        :type update: bool, optional
        :param types: List of STIX2 types to filter, defaults to None
        :type types: list, optional
        """
        # Extract
        embedded_relationships = self.extract_embedded_relationships(stix_object, types)
        created_by_id = embedded_relationships["created_by"]
        object_marking_ids = embedded_relationships["object_marking"]
        object_label_ids = embedded_relationships["object_label"]
        open_vocabs = embedded_relationships["open_vocabs"]
        granted_refs_ids = embedded_relationships["granted_refs"]
        kill_chain_phases_ids = embedded_relationships["kill_chain_phases"]
        object_refs_ids = embedded_relationships["object_refs"]
        external_references_ids = embedded_relationships["external_references"]
        reports = embedded_relationships["reports"]
        sample_refs_ids = embedded_relationships["sample_refs"]

        # Extract files
        x_opencti_files = []
        if "x_opencti_files" in stix_object:
            x_opencti_files.extend(stix_object["x_opencti_files"])
        if self.opencti.get_attribute_in_extension("files", stix_object) is not None:
            x_opencti_files.extend(
                self.opencti.get_attribute_in_extension("files", stix_object)
            )

        # Prepare all files for direct upload during creation
        files_to_upload = []
        files_markings = []
        no_trigger_import = []
        embedded_flags = []
        staged_sync_files = []
        for file_obj in x_opencti_files:
            data = None
            if "data" in file_obj:
                data = base64.b64decode(file_obj["data"])
            if data is not None:
                files_to_upload.append(
                    self.opencti.file(
                        file_obj["name"],
                        data,
                        file_obj.get("mime_type", "application/octet-stream"),
                    )
                )
                files_markings.append(file_obj.get("object_marking_refs", None))
                no_trigger_import.append(file_obj.get("no_trigger_import", False))
                embedded_flags.append(file_obj.get("embedded", False))
            elif "x_opencti_storage_key" in file_obj:
                staged_sync_files.append(file_obj)

        # Extra
        extras = {
            "created_by_id": created_by_id,
            "object_marking_ids": object_marking_ids,
            "object_label_ids": object_label_ids,
            "open_vocabs": open_vocabs,
            "granted_refs_ids": granted_refs_ids,
            "kill_chain_phases_ids": kill_chain_phases_ids,
            "object_ids": object_refs_ids,
            "external_references_ids": external_references_ids,
            "reports": reports,
            "sample_ids": sample_refs_ids,
            "files": files_to_upload if files_to_upload else None,
            "filesMarkings": files_markings if files_markings else None,
            "noTriggerImport": no_trigger_import if no_trigger_import else None,
            "embedded": embedded_flags if embedded_flags else None,
        }
        upsert_operations = self.opencti.get_attribute_in_extension(
            "opencti_upsert_operations", stix_object
        )
        if stix_object["type"] == "simple-observable":
            stix_observable_result = self.opencti.stix_cyber_observable.create(
                simple_observable_id=stix_object["id"],
                simple_observable_key=stix_object["key"],
                simple_observable_value=(
                    stix_object["value"]
                    if stix_object["key"] not in OBSERVABLES_VALUE_INT
                    else int(stix_object["value"])
                ),
                simple_observable_description=(
                    stix_object["description"] if "description" in stix_object else None
                ),
                x_opencti_score=(
                    stix_object["x_opencti_score"]
                    if "x_opencti_score" in stix_object
                    else None
                ),
                createdBy=(
                    extras["created_by_id"] if "created_by_id" in extras else None
                ),
                objectMarking=(
                    extras["object_marking_ids"]
                    if "object_marking_ids" in extras
                    else []
                ),
                objectLabel=(
                    extras["object_label_ids"] if "object_label_ids" in extras else None
                ),
                externalReferences=(
                    extras["external_references_ids"]
                    if "external_references_ids" in extras
                    else None
                ),
                createIndicator=(
                    stix_object["x_opencti_create_indicator"]
                    if "x_opencti_create_indicator" in stix_object
                    else None
                ),
                objectOrganization=(
                    extras["granted_refs_ids"] if "granted_refs_ids" in extras else []
                ),
                update=update,
                files=extras.get("files"),
                filesMarkings=extras.get("filesMarkings"),
                noTriggerImport=extras.get("noTriggerImport", False),
                embedded=extras.get("embedded", None),
                upsert_operations=upsert_operations,
            )
        else:
            stix_observable_result = self.opencti.stix_cyber_observable.create(
                observableData=stix_object,
                createdBy=(
                    extras["created_by_id"] if "created_by_id" in extras else None
                ),
                objectMarking=(
                    extras["object_marking_ids"]
                    if "object_marking_ids" in extras
                    else []
                ),
                objectLabel=(
                    extras["object_label_ids"] if "object_label_ids" in extras else None
                ),
                externalReferences=(
                    extras["external_references_ids"]
                    if "external_references_ids" in extras
                    else None
                ),
                objectOrganization=(
                    extras["granted_refs_ids"] if "granted_refs_ids" in extras else []
                ),
                update=update,
                files=extras.get("files"),
                filesMarkings=extras.get("filesMarkings"),
                noTriggerImport=extras.get("noTriggerImport", False),
                embedded=extras.get("embedded", None),
                upsert_operations=upsert_operations,
            )
        if stix_observable_result is not None:
            if "id" in stix_object:
                self.set_in_cache(
                    stix_object["id"],
                    {
                        "id": stix_observable_result["id"],
                        "type": stix_observable_result["entity_type"],
                    },
                )
            self.set_in_cache(
                stix_observable_result["id"],
                {
                    "id": stix_observable_result["id"],
                    "type": stix_observable_result["entity_type"],
                },
            )
            # Iterate over refs to create appropriate relationships
            for key in stix_object.keys():
                if key not in [
                    "created_by_ref",
                    "object_marking_refs",
                    "x_opencti_created_by_ref",
                    "x_opencti_granted_refs",
                    "src_ref",
                    "dst_ref",
                ]:
                    if key.endswith("_ref"):
                        relationship_type = key.replace("_ref", "")
                        if relationship_type.startswith("x_opencti_"):
                            relationship_type = relationship_type.split(
                                "x_opencti_", 1
                            )[1]
                            relationship_type = relationship_type.replace("_", "-")
                            relationship_type = "x_opencti_" + relationship_type
                        else:
                            relationship_type = relationship_type.replace("_", "-")
                        self.opencti.stix_nested_ref_relationship.create(
                            fromId=stix_observable_result["id"],
                            toId=stix_object[key],
                            relationship_type=relationship_type,
                        )
                    elif key.endswith("_refs"):
                        relationship_type = key.replace("_refs", "")
                        if relationship_type.startswith("x_opencti_"):
                            relationship_type = relationship_type.split(
                                "x_opencti_", 1
                            )[1]
                            relationship_type = relationship_type.replace("_", "-")
                            relationship_type = "x_opencti_" + relationship_type
                        else:
                            relationship_type = relationship_type.replace("_", "-")
                        for value in stix_object[key]:
                            self.opencti.stix_nested_ref_relationship.create(
                                fromId=stix_observable_result["id"],
                                toId=value,
                                relationship_type=relationship_type,
                            )
            # A refused staged file must not prevent the nested refs above
            self._import_staged_sync_files(
                IMPORT_PUSH_REF_OBSERVABLE_MUTATION,
                stix_observable_result["id"],
                staged_sync_files,
            )
        else:
            return None

    @staticmethod
    def flatten_custom_field_values(entity: Dict) -> Dict:
        """Flatten the custom field values of an OpenCTI entity, in place.

        Each value of ``customFieldValues`` is set on the entity under its field
        name (``x_opencti_cf_*``), then ``customFieldValues`` is removed.

        :param entity: OpenCTI entity dictionary
        :type entity: Dict
        :return: the same entity, flattened
        :rtype: Dict
        """
        if "customFieldValues" not in entity:
            return entity
        for custom_field_value in entity["customFieldValues"] or []:
            field_name = custom_field_value.get("field_name")
            value = None
            for value_field in [
                "select_values",
                "int_value",
                "float_value",
                "string_value",
                "boolean_value",
                "date_value",
                "select_value",
            ]:
                candidate = custom_field_value.get(value_field)
                if candidate is not None:
                    value = candidate
                    break
            if value is not None:
                entity[field_name] = value
        del entity["customFieldValues"]
        return entity

    @staticmethod
    def extract_custom_field_values(stix_object: Dict) -> Optional[List[Dict]]:
        """Extract the x_ custom properties of a STIX object as custom field inputs.

        Top-level properties take precedence over the ones nested in extensions.
        The platform only keeps the ones matching a custom field definition, so
        the values that can never match one (objects, such as ``x_opencti_files``)
        are not sent.

        :param stix_object: STIX2 object
        :type stix_object: Dict
        :return: list of ``{"field_name", "value"}`` inputs, or None if there is none
        :rtype: Optional[List[Dict]]
        """
        custom_field_values = []
        seen_custom_fields = set()
        for key, value in stix_object.items():
            if key.startswith("x_") and value is not None:
                # A top-level value takes precedence even if it cannot be sent
                seen_custom_fields.add(key)
                if is_custom_field_input_value(value):
                    custom_field_values.append({"field_name": key, "value": value})
        # Also extract x_ custom properties nested inside all extensions
        extensions = stix_object.get("extensions")
        if isinstance(extensions, dict):
            for extension in extensions.values():
                if not isinstance(extension, dict):
                    continue
                for key, value in extension.items():
                    # Keep top-level custom properties precedence over extensions
                    if (
                        key.startswith("x_")
                        and key not in seen_custom_fields
                        and is_custom_field_input_value(value)
                    ):
                        custom_field_values.append({"field_name": key, "value": value})
                        seen_custom_fields.add(key)
        return custom_field_values if len(custom_field_values) > 0 else None

    def import_relationship(
        self, stix_relation: Dict, update: bool = False, types: List = None
    ) -> None:
        """Import a STIX core relationship into OpenCTI.

        :param stix_relation: Valid STIX2 relationship object
        :type stix_relation: Dict
        :param update: Whether to force-merge entities that ambiguously match multiple
            existing records during creation, defaults to False. OpenCTI always upserts
            data by standard id/hash regardless of this flag; it only affects the rare
            case where a single incoming entity matches more than one existing entity.
        :type update: bool, optional
        :param types: List of STIX2 types to filter, defaults to None
        :type types: list, optional
        """
        # Extract
        embedded_relationships = self.extract_embedded_relationships(
            stix_relation, types
        )
        created_by_id = embedded_relationships["created_by"]
        object_marking_ids = embedded_relationships["object_marking"]
        object_label_ids = embedded_relationships["object_label"]
        open_vocabs = embedded_relationships["open_vocabs"]
        granted_refs_ids = embedded_relationships["granted_refs"]
        kill_chain_phases_ids = embedded_relationships["kill_chain_phases"]
        object_refs_ids = embedded_relationships["object_refs"]
        external_references_ids = embedded_relationships["external_references"]
        reports = embedded_relationships["reports"]
        sample_refs_ids = embedded_relationships["sample_refs"]

        # Extra
        extras = {
            "created_by_id": created_by_id,
            "object_marking_ids": object_marking_ids,
            "object_label_ids": object_label_ids,
            "open_vocabs": open_vocabs,
            "granted_refs_ids": granted_refs_ids,
            "kill_chain_phases_ids": kill_chain_phases_ids,
            "object_ids": object_refs_ids,
            "external_references_ids": external_references_ids,
            "reports": reports,
            "sample_ids": sample_refs_ids,
            "custom_field_values": self.extract_custom_field_values(stix_relation),
        }

        # Create the relation

        # Try to guess start_time / stop_time from external reference
        date = None
        if "external_references" in stix_relation:
            for external_reference in stix_relation["external_references"]:
                date = OpenCTIStix2Utils.guess_past_date(
                    external_reference["description"]
                    if "description" in external_reference
                    else external_reference.get("source_name")
                )

        stix_relation_result = self.opencti.stix_core_relationship.import_from_stix2(
            stixRelation=stix_relation, extras=extras, update=update, defaultDate=date
        )
        if stix_relation_result is not None:
            self.set_in_cache(
                stix_relation["id"],
                {
                    "id": stix_relation_result["id"],
                    "type": stix_relation_result["entity_type"],
                },
            )
        else:
            return None

        # Add external references
        for external_reference_id in external_references_ids:
            if external_reference_id in reports:
                self.opencti.report.add_stix_object_or_stix_relationship(
                    id=reports[external_reference_id]["id"],
                    stixObjectOrStixRelationshipId=stix_relation_result["id"],
                )
                self.opencti.report.add_stix_object_or_stix_relationship(
                    id=reports[external_reference_id]["id"],
                    stixObjectOrStixRelationshipId=stix_relation["source_ref"],
                )
                self.opencti.report.add_stix_object_or_stix_relationship(
                    id=reports[external_reference_id]["id"],
                    stixObjectOrStixRelationshipId=stix_relation["target_ref"],
                )

    def import_sighting(
        self,
        stix_sighting: Dict,
        from_id: str,
        to_id: str,
        update: bool = False,
        types: List = None,
    ) -> None:
        """Import a STIX sighting relationship into OpenCTI.

        :param stix_sighting: Valid STIX2 sighting object
        :type stix_sighting: Dict
        :param from_id: ID of the source entity (sighting_of_ref)
        :type from_id: str
        :param to_id: ID of the target entity (where_sighted_ref)
        :type to_id: str
        :param update: Whether to force-merge entities that ambiguously match multiple
            existing records during creation, defaults to False. OpenCTI always upserts
            data by standard id/hash regardless of this flag; it only affects the rare
            case where a single incoming entity matches more than one existing entity.
        :type update: bool, optional
        :param types: List of STIX2 types to filter, defaults to None
        :type types: list, optional
        """
        # Extract
        embedded_relationships = self.extract_embedded_relationships(
            stix_sighting, types
        )
        created_by_id = embedded_relationships["created_by"]
        object_marking_ids = embedded_relationships["object_marking"]
        object_label_ids = embedded_relationships["object_label"]
        open_vocabs = embedded_relationships["open_vocabs"]
        granted_refs_ids = embedded_relationships["granted_refs"]
        kill_chain_phases_ids = embedded_relationships["kill_chain_phases"]
        object_refs_ids = embedded_relationships["object_refs"]
        external_references_ids = embedded_relationships["external_references"]
        reports = embedded_relationships["reports"]
        sample_refs_ids = embedded_relationships["sample_refs"]

        # Extra
        extras = {
            "created_by_id": created_by_id,
            "object_marking_ids": object_marking_ids,
            "object_label_ids": object_label_ids,
            "open_vocabs": open_vocabs,
            "granted_refs_ids": granted_refs_ids,
            "kill_chain_phases_ids": kill_chain_phases_ids,
            "object_ids": object_refs_ids,
            "external_references_ids": external_references_ids,
            "reports": reports,
            "sample_ids": sample_refs_ids,
        }

        # Create the sighting
        upsert_operations = self.opencti.get_attribute_in_extension(
            "opencti_upsert_operations", stix_sighting
        )

        if (
            "x_opencti_negative" not in stix_sighting
            and self.opencti.get_attribute_in_extension("negative", stix_sighting)
            is not None
        ):
            stix_sighting["x_opencti_negative"] = (
                self.opencti.get_attribute_in_extension("negative", stix_sighting)
            )
        if "x_opencti_workflow_id" not in stix_sighting:
            stix_sighting["x_opencti_workflow_id"] = (
                self.opencti.get_attribute_in_extension("workflow_id", stix_sighting)
            )
        stix_sighting_result = self.opencti.stix_sighting_relationship.create(
            fromId=from_id,
            toId=to_id,
            stix_id=stix_sighting["id"] if "id" in stix_sighting else None,
            description=(
                self.convert_markdown(stix_sighting["description"])
                if "description" in stix_sighting
                else None
            ),
            first_seen=(
                stix_sighting["first_seen"] if "first_seen" in stix_sighting else None
            ),
            last_seen=(
                stix_sighting["last_seen"] if "last_seen" in stix_sighting else None
            ),
            count=stix_sighting["count"] if "count" in stix_sighting else 1,
            x_opencti_negative=(
                stix_sighting["x_opencti_negative"]
                if "x_opencti_negative" in stix_sighting
                else False
            ),
            created=stix_sighting["created"] if "created" in stix_sighting else None,
            modified=stix_sighting["modified"] if "modified" in stix_sighting else None,
            confidence=(
                stix_sighting["confidence"] if "confidence" in stix_sighting else None
            ),
            createdBy=extras["created_by_id"] if "created_by_id" in extras else None,
            objectMarking=(
                extras["object_marking_ids"] if "object_marking_ids" in extras else []
            ),
            objectLabel=(
                extras["object_label_ids"] if "object_label_ids" in extras else None
            ),
            externalReferences=(
                extras["external_references_ids"]
                if "external_references_ids" in extras
                else None
            ),
            objectOrganization=(
                extras["granted_refs_ids"] if "granted_refs_ids" in extras else []
            ),
            x_opencti_workflow_id=(
                stix_sighting["x_opencti_workflow_id"]
                if "x_opencti_workflow_id" in stix_sighting
                else None
            ),
            x_opencti_stix_ids=(
                stix_sighting["x_opencti_stix_ids"]
                if "x_opencti_stix_ids" in stix_sighting
                else None
            ),
            update=update,
            ignore_dates=(
                stix_sighting["x_opencti_ignore_dates"]
                if "x_opencti_ignore_dates" in stix_sighting
                else None
            ),
            upsert_operations=upsert_operations,
            custom_field_values=self.extract_custom_field_values(stix_sighting),
        )
        if stix_sighting_result is not None:
            self.set_in_cache(
                stix_sighting["id"],
                {
                    "id": stix_sighting_result["id"],
                    "type": stix_sighting_result["entity_type"],
                },
            )
        else:
            return None

    # endregion

    # region export
    @staticmethod
    def _is_backend_stix_2_0(entity_type: str, stix_version: Optional[str]) -> bool:
        """Tell whether the backend STIX 2.0 converter is used for this type.

        :param entity_type: Type looked up in ``_STIX_2_0_BACKEND_ENTITY_TYPES``:
            an OpenCTI entity type (e.g. ``Malware``), or the abstract type of a
            relationship (see ``_stix_2_0_dispatch_type``), never its
            relationship type (``uses``)
        :type entity_type: str
        :param stix_version: STIX version requested by the caller
        :type stix_version: str, optional
        :return: True if the caller opted in and the type is migrated
        :rtype: bool
        """
        return (
            stix_version == STIX_VERSION_2_0
            and entity_type in _STIX_2_0_BACKEND_ENTITY_TYPES
        )

    @staticmethod
    def _stix_2_0_dispatch_type(
        entity_type: str, parent_types: Optional[List[str]]
    ) -> str:
        """Type of a raw GraphQL entity, as listed in ``_STIX_2_0_BACKEND_ENTITY_TYPES``.

        The ``entity_type`` of a core relationship is its relationship type
        (e.g. ``uses``), so it is listed by its abstract type.

        :param entity_type: OpenCTI entity type (e.g. ``Malware``, ``uses``)
        :type entity_type: str
        :param parent_types: OpenCTI parent types of the entity
        :type parent_types: List[str], optional
        :return: ``stix-core-relationship`` for a core relationship, else the
            entity type
        :rtype: str
        """
        if "stix-core-relationship" in (parent_types or []):
            return "stix-core-relationship"
        return entity_type

    @staticmethod
    def _nested_ref_key_prefix(relationship_type: str) -> str:
        """Key of a nested ref, without its ``_ref`` / ``_refs`` suffix.

        :param relationship_type: Nested ref relationship type (``obs_belongs-to``)
        :type relationship_type: str
        :return: Key prefix (``belongs_to``)
        :rtype: str
        """
        return relationship_type.replace("obs_", "").replace("-", "_")

    @staticmethod
    def _add_legacy_nested_refs(entity: Dict, nested_refs: List[Dict]) -> None:
        """Add nested refs to an exported entity, with the legacy key names.

        The key is the relationship type without the ``obs_`` prefix, with
        ``_ref`` for a single ref and ``_refs`` for a multiple one.

        :param entity: STIX entity being exported
        :type entity: Dict
        :param nested_refs: Nested ref relationships starting from the entity
        :type nested_refs: List[Dict]
        """
        for nested_ref in nested_refs:
            # The target is null when the user cannot read it.
            target_id = (nested_ref.get("to") or {}).get("standard_id")
            if target_id is None:
                continue
            relationship_type = nested_ref["relationship_type"]
            key = OpenCTIStix2._nested_ref_key_prefix(relationship_type)
            # dirty fix because the sample and operating-system ref are not multiple for a Malware Analysis
            # will be replaced by a proper toStix converter in the back
            if not MultipleRefRelationship.has_value(relationship_type) or (
                entity["type"] == "malware-analysis"
                and relationship_type in ["operating-system", "sample"]
            ):
                entity[key + "_ref"] = target_id
            elif isinstance(entity.get(key + "_refs"), list):
                entity[key + "_refs"].append(target_id)
            else:
                entity[key + "_refs"] = [target_id]

    def _rebuild_legacy_nested_refs(
        self, entity: Dict, nested_refs: List[Dict]
    ) -> None:
        """Replace the backend nested refs that the legacy export outputs differently.

        See ``_STIX_2_0_LEGACY_NESTED_REF_KEYS``.

        :param entity: STIX 2.0 entity produced by the backend
        :type entity: Dict
        :param nested_refs: Nested refs of the entity, read with the export
            access filter, as in the legacy export
        :type nested_refs: List[Dict]
        """
        replaced_keys = _STIX_2_0_LEGACY_NESTED_REF_KEYS[entity["type"]]
        for key in replaced_keys:
            entity.pop(key, None)
        # Filtered here: `stixNestedRefRelationships` ignores `relationship_type`.
        relationship_types = set(replaced_keys.values())
        self._add_legacy_nested_refs(
            entity,
            [
                nested_ref
                for nested_ref in nested_refs
                if nested_ref["relationship_type"] in relationship_types
            ],
        )

    def _remove_nested_refs_excluded_by_filter(
        self,
        entity: Dict,
        access_filter: Dict,
        allowed_nested_refs: Optional[List[Dict]] = None,
        key_prefixes: Optional[Dict[str, str]] = None,
    ) -> None:
        """Remove the nested refs that the export access filter excludes.

        The backend STIX 2.0 converter resolves nested refs (``sample_refs``,
        ``operating_system_refs``...) with the user's rights only, not with the
        export access filter (e.g. the content max markings). The legacy path
        applies that filter when it loads the nested refs, so do the same here:
        the refs listed without the filter but not with it are removed.

        A ref is identified by its key and its target: the same target can be
        referenced by an allowed ref and an excluded one (e.g. the same address
        in ``from_ref`` and ``to_refs``).

        :param entity: STIX 2.0 entity produced by the backend
        :type entity: Dict
        :param access_filter: Access filter of the export
        :type access_filter: Dict
        :param allowed_nested_refs: Nested refs already read with the access
            filter, defaults to None (read here)
        :type allowed_nested_refs: List[Dict], optional
        :param key_prefixes: Key prefix of the ref of a relationship type, when
            it is not the default one (see ``_nested_ref_key_prefix``),
            defaults to None
        :type key_prefixes: Dict[str, str], optional
        """
        key_prefixes = key_prefixes or {}

        def refs(nested_refs: List[Dict]) -> set:
            """(backend key prefix, target id) of each nested ref."""
            return {
                (
                    key_prefixes.get(nested_ref["relationship_type"])
                    or _STIX_2_0_NESTED_REF_KEY_PREFIXES.get(
                        nested_ref["relationship_type"],
                        self._nested_ref_key_prefix(nested_ref["relationship_type"]),
                    ),
                    (nested_ref.get("to") or {}).get("standard_id"),
                )
                for nested_ref in nested_refs
            }

        nested_ref_client = self.opencti.stix_nested_ref_relationship
        all_refs = refs(
            nested_ref_client.list(fromId=entity["x_opencti_id"], getAll=True)
        )
        if allowed_nested_refs is None:
            allowed_nested_refs = nested_ref_client.list(
                fromId=entity["x_opencti_id"], filters=access_filter, getAll=True
            )
        excluded_refs = all_refs - refs(allowed_nested_refs)
        if not excluded_refs:
            return
        # Only string values are refs: custom fields can also end with `_ref`
        # and hold a list, which is not hashable.
        for key in list(entity):
            value = entity[key]
            if key.endswith("_ref") and isinstance(value, str):
                if (key[: -len("_ref")], value) in excluded_refs:
                    del entity[key]
            elif key.endswith("_refs") and isinstance(value, list):
                prefix = key[: -len("_refs")]
                kept = [
                    ref
                    for ref in value
                    if not (isinstance(ref, str) and (prefix, ref) in excluded_refs)
                ]
                if kept:
                    entity[key] = kept
                else:
                    del entity[key]

    def _convert_external_references(
        self, external_references: List[Dict], excluded_marking_ids: set
    ) -> List:
        """Convert raw GraphQL external references to STIX external references.

        Empty values are left out and the attached files are embedded under
        ``x_opencti_files``, with their content, unless they carry a marking
        excluded by the export access filter.

        :param external_references: raw ``externalReferences`` of an entity
        :type external_references: List[Dict]
        :param excluded_marking_ids: Internal ids of the excluded markings
        :type excluded_marking_ids: set
        :return: STIX external references
        :rtype: List
        """
        result = []
        for entity_external_reference in external_references:
            external_reference = dict()
            if self.opencti.not_empty(entity_external_reference["source_name"]):
                external_reference["source_name"] = entity_external_reference[
                    "source_name"
                ]
            if self.opencti.not_empty(entity_external_reference["description"]):
                external_reference["description"] = entity_external_reference[
                    "description"
                ]
            if self.opencti.not_empty(entity_external_reference["url"]):
                external_reference["url"] = entity_external_reference["url"]
            if self.opencti.not_empty(entity_external_reference["hash"]):
                external_reference["hash"] = entity_external_reference["hash"]
            if self.opencti.not_empty(entity_external_reference["external_id"]):
                external_reference["external_id"] = entity_external_reference[
                    "external_id"
                ]
            shareable_files = [
                file
                for file in entity_external_reference.get("importFiles") or []
                if self._is_file_shareable(file, excluded_marking_ids)
            ]
            if len(shareable_files) > 0:
                external_reference["x_opencti_files"] = []
                for file in shareable_files:
                    data = self.opencti.fetch_opencti_file_by_id(
                        file["id"], binary=True, serialize=True
                    )
                    x_opencti_file = {
                        "name": file["name"],
                        "data": data,
                        "mime_type": file["metaData"]["mimetype"],
                        "version": file["metaData"].get("version", None),
                    }
                    if "objectMarking" in file:
                        x_opencti_file["object_marking_refs"] = []
                        for file_marking in file["objectMarking"]:
                            # Kept so prepare_export adds it to the bundle
                            self.export_file_marking_definitions[
                                file_marking["standard_id"]
                            ] = file_marking
                            x_opencti_file["object_marking_refs"].append(
                                file_marking["standard_id"]
                            )
                    external_reference["x_opencti_files"].append(x_opencti_file)
            result.append(external_reference)
        return result

    def _generate_backend_stix_2_0_export(
        self,
        entity: Dict,
        dispatch_type: str,
        no_custom_attributes: bool = False,
        excluded_marking_ids: Optional[set] = None,
    ) -> Dict:
        """Get the STIX 2.0 representation of an entity from the backend.

        The raw GraphQL keys listed in ``_STIX_2_0_PRESERVED_KEYS`` are kept so
        that ``prepare_export`` can add the related objects to the bundle.
        External references are rebuilt with the legacy rules, which embed the
        attached files, and ``no_custom_attributes`` drops the same keys as the
        legacy export.

        :param entity: OpenCTI entity dictionary, as returned by a reader
        :type entity: Dict
        :param dispatch_type: Type of the entity, as returned by
            ``_stix_2_0_dispatch_type``
        :type dispatch_type: str
        :param no_custom_attributes: Whether to exclude custom attributes, defaults to False
        :type no_custom_attributes: bool, optional
        :param excluded_marking_ids: Internal ids of the markings excluded by the
            export access filter, defaults to None (no exclusion)
        :type excluded_marking_ids: set, optional
        :return: STIX 2.0 entity dictionary, or ``None`` for a relationship or
            a sighting the backend cannot convert
        :rtype: Dict or None
        :raises ValueError: if the backend returns no payload for another type
        """
        # `stixCoreObject` does not return the relationships.
        to_stix = {
            "stix-core-relationship": self.opencti.stix_core_relationship.to_stix,
            "stix-sighting-relationship": self.opencti.stix_sighting_relationship.to_stix,
        }.get(dispatch_type, self.opencti.stix_core_object.to_stix)
        backend_stix = to_stix(id=entity["id"], version=STIX_VERSION_2_0)
        if backend_stix is None:
            # The backend only converts a relationship whose source and target
            # the user can read: `generate_export` falls back to the legacy
            # converter, which exports it without the unreadable endpoint ref.
            if dispatch_type in _STIX_2_0_RELATIONSHIP_TYPES.values():
                return None
            raise ValueError(
                f"Backend STIX 2.0 conversion returned no payload for "
                f"{entity['entity_type']} {entity['id']!r}"
            )
        for key in _STIX_2_0_REBUILT_KEYS:
            backend_stix.pop(key, None)
        # The backend only outputs the external reference metadata, not the
        # attached files. Without custom attributes, the legacy export omits
        # the kill chain phases (`x_opencti_order`) and external references.
        # SCOs carry them as `x_opencti_external_references` (custom SCOs
        # also as `external_references`): the legacy export, and the import,
        # use `external_references` on every type.
        # TODO(stix-2-0-migration): the two rules below set the export format.
        # MOVE them to the backend converter before deleting the legacy path,
        # do not delete them (the import does not read `x509_v3_extensions`).
        backend_stix.pop("external_references", None)
        backend_stix.pop("x_opencti_external_references", None)
        # X509-Certificate: the legacy export, and the import, use flat keys.
        backend_stix.update(backend_stix.pop("x509_v3_extensions", None) or {})
        if no_custom_attributes:
            backend_stix.pop("kill_chain_phases", None)
        elif entity.get("externalReferences"):
            backend_stix["external_references"] = self._convert_external_references(
                entity["externalReferences"], excluded_marking_ids or set()
            )
        # Same filter as the end of the legacy `generate_export`: empty raw
        # keys are not kept (e.g. `importFiles: []` would leak into the export).
        for key in _STIX_2_0_PRESERVED_KEYS:
            if key in entity and self.opencti.not_empty(entity[key]):
                backend_stix[key] = entity[key]
        return backend_stix

    def _generate_procedure_export(
        self,
        entity: Dict,
        no_custom_attributes: bool = False,
        excluded_marking_ids: Optional[set] = None,
        access_filter: Optional[Dict] = None,
    ) -> Dict:
        """Get the STIX representation of a procedure.

        The procedure is serialized by ``Procedure.to_stix_export``, which
        expands the techniques, vulnerabilities, tactics and report sources
        the platform stores as relationships, kill chain phases and containment.
        As for the backend STIX 2.0 export, the raw GraphQL keys of
        ``_STIX_2_0_PRESERVED_KEYS`` are kept so that ``prepare_export`` can add
        the related objects to the bundle, and external references are rebuilt
        with the legacy rules.

        :param entity: OpenCTI procedure dictionary, as returned by the reader
        :type entity: Dict
        :param no_custom_attributes: Whether to exclude custom attributes, defaults to False
        :type no_custom_attributes: bool, optional
        :param excluded_marking_ids: Internal ids of the markings excluded by the
            export access filter, defaults to None (no exclusion)
        :type excluded_marking_ids: set, optional
        :param access_filter: Access filter for the export, applied to the links
            of the procedure, defaults to None
        :type access_filter: Dict, optional
        :return: STIX entity dictionary
        :rtype: Dict
        """
        stix = self.opencti.procedure.to_stix_export(entity["id"], access_filter)
        for key in _STIX_2_0_REBUILT_KEYS:
            stix.pop(key, None)
        stix.pop("external_references", None)
        if no_custom_attributes:
            stix.pop("extensions", None)
        elif entity.get("externalReferences"):
            stix["external_references"] = self._convert_external_references(
                entity["externalReferences"], excluded_marking_ids or set()
            )
        for key in _STIX_2_0_PRESERVED_KEYS:
            if key in entity and self.opencti.not_empty(entity[key]):
                stix[key] = entity[key]
        stix["x_opencti_id"] = entity["id"]
        if not no_custom_attributes:
            stix["x_opencti_type"] = entity["entity_type"]
        return {k: v for k, v in stix.items() if self.opencti.not_empty(v)}

    def generate_export(
        self,
        entity: Dict,
        no_custom_attributes: bool = False,
        access_filter: Dict = None,
        stix_version: Optional[str] = None,
    ) -> Dict:
        """Generate a STIX2 export from an OpenCTI entity.

        :param entity: OpenCTI entity dictionary to export
        :type entity: Dict
        :param no_custom_attributes: Whether to exclude custom x_opencti attributes, defaults to False
        :type no_custom_attributes: bool, optional
        :param access_filter: Access filter for the export, external reference files
            carrying an excluded marking are not embedded, defaults to None
        :type access_filter: Dict, optional
        :param stix_version: ``STIX_VERSION_2_0`` to use the backend STIX 2.0
            converter for the migrated types, defaults to None (legacy converter)
        :type stix_version: str, optional
        :return: STIX2 formatted entity dictionary
        :rtype: Dict
        """
        excluded_marking_ids = self._get_excluded_marking_ids(access_filter)
        if entity["entity_type"] == "Procedure":
            return self._generate_procedure_export(
                entity, no_custom_attributes, excluded_marking_ids, access_filter
            )
        dispatch_type = self._stix_2_0_dispatch_type(
            entity["entity_type"], entity.get("parent_types")
        )
        if self._is_backend_stix_2_0(dispatch_type, stix_version):
            backend_stix = self._generate_backend_stix_2_0_export(
                entity, dispatch_type, no_custom_attributes, excluded_marking_ids
            )
            if backend_stix is not None:
                return backend_stix
            self.opencti.app_logger.warning(
                "Backend STIX 2.0 conversion unavailable for a relationship, "
                "legacy converter used",
                {"id": entity["id"], "entity_type": entity["entity_type"]},
            )

        # Handle model deviation
        original_entity_type = entity["entity_type"]

        # Identities
        if IdentityTypes.has_value(entity["entity_type"]):
            entity["entity_type"] = "Identity"

        # Threat-Actors
        if ThreatActorTypes.has_value(entity["entity_type"]):
            if not no_custom_attributes:
                entity["x_opencti_type"] = entity["entity_type"]
            if entity["entity_type"] == "Threat-Actor-Group":
                entity["threat_actor_group"] = entity["name"]
            entity["entity_type"] = "Threat-Actor"

        # Locations
        if LocationTypes.has_value(entity["entity_type"]):
            if not no_custom_attributes:
                entity["x_opencti_location_type"] = entity["entity_type"]
            if entity["entity_type"] == "City":
                entity["city"] = entity["name"]
            elif entity["entity_type"] == "Country":
                entity["country"] = entity["name"]
            elif entity["entity_type"] == "Region":
                entity["region"] = entity["name"]
            entity["entity_type"] = "Location"

        # Malware
        if entity["entity_type"] == "Malware":
            if "is_family" not in entity or not isinstance(entity["is_family"], bool):
                entity["is_family"] = True

        # Threat Actor
        if entity["entity_type"] == "Threat-Actor-Group":
            entity["entity_type"] = "Threat-Actor"
        if entity["entity_type"] == "Threat-Actor-Individual":
            entity["entity_type"] = "Threat-Actor"

        # Files
        if entity["entity_type"] == "StixFile":
            entity["entity_type"] = "File"

        # Case Incident
        if entity["entity_type"] == "Case-Incident":
            entity["standard_id"] = "x-opencti-" + entity["standard_id"]
            entity["entity_type"] = "x-opencti-" + entity["entity_type"]

        # Case RFI
        if entity["entity_type"] == "Case-Rfi":
            entity["standard_id"] = "x-opencti-" + entity["standard_id"]
            entity["entity_type"] = "x-opencti-" + entity["entity_type"]

        # Case RFT
        if entity["entity_type"] == "Case-Rft":
            entity["standard_id"] = "x-opencti-" + entity["standard_id"]
            entity["entity_type"] = "x-opencti-" + entity["entity_type"]

        # Feedback
        if entity["entity_type"] == "Feedback":
            entity["standard_id"] = "x-opencti-" + entity["standard_id"]
            entity["entity_type"] = "x-opencti-" + entity["entity_type"]

        # Task
        if entity["entity_type"] == "Task":
            entity["standard_id"] = "x-opencti-" + entity["standard_id"]
            entity["entity_type"] = "x-opencti-" + entity["entity_type"]

        # Data component
        if entity["entity_type"] == "Data-Component":
            entity["standard_id"] = "x-mitre-" + entity["standard_id"]
            entity["entity_type"] = "x-mitre-" + entity["entity_type"]

        # Data source
        if entity["entity_type"] == "Data-Source":
            entity["standard_id"] = "x-mitre-" + entity["standard_id"]
            entity["entity_type"] = "x-mitre-" + entity["entity_type"]
            if "platforms" in entity and entity["platforms"] is not None:
                entity["x_mitre_platforms"] = entity["platforms"]
                del entity["platforms"]
            if (
                "collection_layers" in entity
                and entity["collection_layers"] is not None
            ):
                entity["x_mitre_collection_layers"] = entity["collection_layers"]
                del entity["collection_layers"]

        # Dates
        if (
            "valid_from" in entity
            and "valid_until" in entity
            and entity["valid_from"] == entity["valid_until"]
        ):
            valid_until_converted_datetime = datetime.datetime.strptime(
                entity["valid_until"], "%Y-%m-%dT%H:%M:%S.%fZ"
            )
            new_valid_until = valid_until_converted_datetime + datetime.timedelta(
                seconds=1
            )
            valid_until_converted_string = new_valid_until.strftime(
                "%Y-%m-%dT%H:%M:%S.%fZ"
            )
            entity["valid_until"] = valid_until_converted_string

        # Flatten
        if "tasks" in entity:
            del entity["tasks"]

        if "status" in entity and entity["status"] is not None:
            entity["x_opencti_workflow_id"] = entity["status"].get("id")
        if "status" in entity:
            del entity["status"]

        if "objectLabel" in entity and len(entity["objectLabel"]) > 0:
            entity["labels"] = []
            for object_label in entity["objectLabel"]:
                entity["labels"].append(object_label["value"])
        if "objectLabel" in entity:
            del entity["objectLabel"]
            del entity["objectLabelIds"]
        if (
            not no_custom_attributes
            and "killChainPhases" in entity
            and len(entity["killChainPhases"]) > 0
        ):
            entity["kill_chain_phases"] = []
            for object_kill_chain_phase in entity["killChainPhases"]:
                kill_chain_phase = {
                    "kill_chain_name": object_kill_chain_phase["kill_chain_name"],
                    "phase_name": object_kill_chain_phase["phase_name"],
                    "x_opencti_order": object_kill_chain_phase["x_opencti_order"],
                }
                entity["kill_chain_phases"].append(kill_chain_phase)
        if "killChainPhases" in entity:
            del entity["killChainPhases"]
            del entity["killChainPhasesIds"]
        if (
            not no_custom_attributes
            and "externalReferences" in entity
            and len(entity["externalReferences"]) > 0
        ):
            entity["external_references"] = self._convert_external_references(
                entity["externalReferences"], excluded_marking_ids
            )
        if "externalReferences" in entity:
            del entity["externalReferences"]
            del entity["externalReferencesIds"]
        if "indicators" in entity:
            del entity["indicators"]
            del entity["indicatorsIds"]
        if "hashes" in entity:
            hashes = entity["hashes"]
            entity["hashes"] = {}
            for hash_item in hashes:
                entity["hashes"][hash_item["algorithm"]] = hash_item["hash"]

        # Flatten custom fields
        self.flatten_custom_field_values(entity)
        # Final
        entity["x_opencti_id"] = entity["id"]
        if not no_custom_attributes:
            entity["x_opencti_type"] = original_entity_type
        entity["id"] = entity["standard_id"]
        entity["type"] = entity["entity_type"].lower()
        del entity["standard_id"]
        del entity["entity_type"]
        del entity["parent_types"]
        if "created_at" in entity:
            del entity["created_at"]
        if "updated_at" in entity:
            del entity["updated_at"]

        return {k: v for k, v in entity.items() if self.opencti.not_empty(v)}

    @staticmethod
    def prepare_id_filters_export(
        entity_id: Union[str, List[str]], access_filter: Dict = None
    ) -> Dict:
        """Prepare filter configuration for entity ID-based export queries.

        :param entity_id: Single entity ID or list of entity IDs to filter
        :type entity_id: Union[str, List[str]]
        :param access_filter: Additional access filter to combine, defaults to None
        :type access_filter: Dict, optional
        :return: Filter configuration dictionary for API queries
        :rtype: Dict
        """
        if access_filter is not None:
            return {
                "mode": "and",
                "filterGroups": [
                    {
                        "mode": "or",
                        "filters": [
                            {
                                "key": "ids",
                                "values": (
                                    entity_id
                                    if isinstance(entity_id, list)
                                    else [entity_id]
                                ),
                            }
                        ],
                        "filterGroups": [],
                    },
                    access_filter,
                ],
                "filters": [],
            }
        else:
            return {
                "mode": "and",
                "filterGroups": [],
                "filters": [
                    {
                        "key": "ids",
                        "mode": "or",
                        "values": (
                            entity_id if isinstance(entity_id, list) else [entity_id]
                        ),
                    }
                ],
            }

    @staticmethod
    def _is_restricted_identity(identity: Dict) -> bool:
        """Detect the platform's restricted-access placeholder identity."""
        return (
            identity.get("name") == "Restricted"
            and identity.get("identity_class") == "Restricted"
        )

    @staticmethod
    def _get_excluded_marking_ids(access_filter: Optional[Dict]) -> set:
        """Collect the marking ids an export access filter excludes.

        The export access filter excludes content with ``objectMarking``
        ``not_eq`` filters (see ``getExportFilter`` on the platform side).

        :param access_filter: Access filter for the export, may be None
        :type access_filter: Dict, optional
        :return: Internal ids of the excluded markings
        :rtype: set
        """
        excluded_marking_ids = set()
        if not access_filter:
            return excluded_marking_ids
        for export_filter in access_filter.get("filters") or []:
            keys = export_filter.get("key")
            keys = keys if isinstance(keys, list) else [keys]
            if "objectMarking" in keys and export_filter.get("operator") == "not_eq":
                excluded_marking_ids.update(export_filter.get("values") or [])
        for filter_group in access_filter.get("filterGroups") or []:
            excluded_marking_ids.update(
                OpenCTIStix2._get_excluded_marking_ids(filter_group)
            )
        return excluded_marking_ids

    @staticmethod
    def _is_file_shareable(file: Dict, excluded_marking_ids: set) -> bool:
        """Tell whether a file can be embedded in an export.

        A file whose markings (or marking ids) were not read is not shareable
        when some markings are excluded, as nothing proves it is under the
        export restrictions.

        :param file: File as returned by the API (``importFiles`` entry)
        :type file: Dict
        :param excluded_marking_ids: Internal ids of the excluded markings
        :type excluded_marking_ids: set
        :return: True if the file can be embedded
        :rtype: bool
        """
        if len(excluded_marking_ids) == 0:
            return True
        if file.get("objectMarking") is None:
            return False
        return not any(
            marking.get("id") is None or marking["id"] in excluded_marking_ids
            for marking in file["objectMarking"]
        )

    @staticmethod
    def _marking_to_stix(marking: Dict, spec_version: str = SPEC_VERSION) -> Dict:
        """Convert an API marking definition to a STIX marking definition."""
        if marking["definition_type"] == "TLP":
            created = "2017-01-20T00:00:00.000Z"
        else:
            created = marking["created"]
        return {
            "type": "marking-definition",
            "spec_version": spec_version,
            "id": marking["standard_id"],
            "created": created,
            "definition_type": marking["definition_type"].lower(),
            "name": marking["definition"],
            "definition": {
                marking["definition_type"]
                .lower(): marking["definition"]
                .lower()
                .replace("tlp:", "")
            },
        }

    def _export_marking_definition(
        self,
        marking: Dict,
        is_backend_stix_2_0: bool,
        no_custom_attributes: bool = False,
    ) -> Dict:
        """Get the STIX marking definition of a marking read with an exported object.

        An object exported by the backend STIX 2.0 converter gets its markings
        from the same converter. They are cached by marking id and modification
        date, so a marking updated since is read again (unless an upsert kept
        its modification date). A marking the backend cannot convert, or read
        without its id, is built client-side with the legacy rules instead, so
        that it does not fail the whole export.

        An object exported by the legacy converter keeps legacy markings: in a
        bundle mixing both, the first copy of a shared marking is kept.

        :param marking: Marking definition as returned by the API
            (``objectMarking`` entry)
        :type marking: Dict
        :param is_backend_stix_2_0: Whether the object carrying the marking is
            exported by the backend STIX 2.0 converter
        :type is_backend_stix_2_0: bool
        :param no_custom_attributes: Whether to exclude custom attributes, defaults to False
        :type no_custom_attributes: bool, optional
        :return: STIX marking definition, a copy the caller can edit
        :rtype: Dict
        """
        # TODO(stix-2-0-migration): DELETE the legacy branch once every entity is migrated.
        if not is_backend_stix_2_0:
            return self._marking_to_stix(marking)
        marking_id = marking.get("id")
        cache_key = (marking_id, marking.get("modified"))
        marking_definition = self.stix_2_0_marking_definitions.get(cache_key)
        if marking_definition is None and marking_id is not None:
            marking_definition = self.opencti.marking_definition.to_stix(
                id=marking_id, version=STIX_VERSION_2_0
            )
            if marking_definition is not None and marking.get("modified") is not None:
                self.stix_2_0_marking_definitions[cache_key] = marking_definition
        if marking_definition is None:
            self.opencti.app_logger.warning(
                "Backend STIX 2.0 conversion unavailable for a marking definition, "
                "built client-side",
                {"id": marking_id, "standard_id": marking.get("standard_id")},
            )
            marking_definition = self._marking_to_stix(marking, "2.0")
        if no_custom_attributes:
            marking_definition = {
                key: value
                for key, value in marking_definition.items()
                if not key.startswith("x_")
            }
        return copy.deepcopy(marking_definition)

    @staticmethod
    def _append_marking_definition(result: List, marking_definition: Dict) -> None:
        """Add a marking definition to the export objects, once."""
        if not any(
            stix_object.get("id") == marking_definition["id"] for stix_object in result
        ):
            result.append(marking_definition)

    def prepare_export(
        self,
        entity: Dict,
        mode: str = "simple",
        access_filter: Dict = None,
        no_custom_attributes: bool = False,
        stix_version: Optional[str] = None,
    ) -> List:
        """Prepare an entity for STIX2 export with related objects.

        :param entity: Entity dictionary to prepare for export
        :type entity: Dict
        :param mode: Export mode - 'simple' for entity only, 'full' for entity with relations
        :type mode: str
        :param access_filter: Access filter for the export, defaults to None
        :type access_filter: Dict, optional
        :param no_custom_attributes: Whether to exclude custom attributes, defaults to False
        :type no_custom_attributes: bool, optional
        :param stix_version: STIX version passed to ``generate_export`` for the
            related objects, defaults to None (legacy converter)
        :type stix_version: str, optional
        :return: List of STIX2 objects ready for export
        :rtype: List
        """
        result = []
        objects_to_get = []
        self._rewrite_embedded_image_uris_for_export(entity)

        # Entities produced by the backend STIX 2.0 converter already carry
        # their nested refs, and their marking definitions come from the same
        # converter. Keyed on the opt-in and the type, not on `spec_version`:
        # legacy entities also carry the stored `spec_version`, which may be
        # "2.0". The backend relationships carry their relationship type as
        # `x_opencti_type` (e.g. `uses`), so they are recognized by their STIX
        # type.
        # TODO(stix-2-0-migration): DELETE once every entity is migrated.
        is_backend_stix_2_0 = self._is_backend_stix_2_0(
            _STIX_2_0_RELATIONSHIP_TYPES.get(
                entity["type"], entity.get("x_opencti_type")
            ),
            stix_version,
        )

        # CreatedByRef
        if (
            not no_custom_attributes
            and "createdBy" in entity
            and entity["createdBy"] is not None
            and not self._is_restricted_identity(entity["createdBy"])
        ):
            created_by = self.generate_export(
                entity=entity["createdBy"], stix_version=stix_version
            )
            if entity["type"] in STIX_CYBER_OBSERVABLE_MAPPING:
                entity["x_opencti_created_by_ref"] = created_by["id"]
            else:
                entity["created_by_ref"] = created_by["id"]
            result.append(created_by)
        # Labels
        if entity["type"] in STIX_CYBER_OBSERVABLE_MAPPING and "labels" in entity:
            entity["x_opencti_labels"] = entity["labels"]
            del entity["labels"]

        if "createdBy" in entity:
            del entity["createdBy"]
            del entity["createdById"]
        if "observables" in entity:
            del entity["observables"]
            del entity["observablesIds"]
        if "creators" in entity:
            del entity["creators"]

        # DataSource
        if (
            not no_custom_attributes
            and "dataSource" in entity
            and entity["dataSource"] is not None
        ):
            data_source = self.generate_export(
                entity["dataSource"], stix_version=stix_version
            )
            entity["x_mitre_data_source_ref"] = data_source["id"]
            result.append(data_source)
        if "dataSource" in entity:
            del entity["dataSource"]
            del entity["dataSourceId"]

        security_coverage_results = []
        security_coverage_result_of = None
        if entity["type"] == "security-coverage":
            security_coverage_results = entity.get("results") or []
            if "results" in entity:
                del entity["results"]
            if "objectCovered" in entity:
                del entity["objectCovered"]
        if entity["type"] == "security-coverage-result":
            security_coverage_result_of = entity.get("resultOf")
            if "resultOf" in entity:
                del entity["resultOf"]

        # Dates
        if "first_seen" in entity and entity["first_seen"].startswith("1970"):
            del entity["first_seen"]
        if "start_time" in entity and entity["start_time"].startswith("1970"):
            del entity["start_time"]
        if "last_seen" in entity and entity["last_seen"].startswith("5138"):
            del entity["last_seen"]
        if "stop_time" in entity and entity["stop_time"].startswith("5138"):
            del entity["stop_time"]

        entity_copy = entity.copy()
        if no_custom_attributes:
            if "external_references" in entity:
                del entity["external_references"]
            for key in entity_copy.keys():
                if key.startswith("x_"):
                    del entity[key]
            entity["x_opencti_id"] = entity_copy["x_opencti_id"]
        # ObjectOrganization
        if (
            not no_custom_attributes
            and "objectOrganization" in entity
            and len(entity["objectOrganization"]) > 0
        ):
            entity["x_opencti_granted_refs"] = []
            for entity_organization in entity["objectOrganization"]:
                entity["x_opencti_granted_refs"].append(
                    entity_organization["standard_id"]
                )
        if "objectOrganization" in entity:
            del entity["objectOrganization"]

        # ObjectMarkingRefs
        if (
            not no_custom_attributes
            and "objectMarking" in entity
            and len(entity["objectMarking"]) > 0
        ):
            entity["object_marking_refs"] = []
            for entity_marking_definition in entity["objectMarking"]:
                marking_definition = self._export_marking_definition(
                    entity_marking_definition, is_backend_stix_2_0
                )
                result.append(marking_definition)
                entity["object_marking_refs"].append(marking_definition["id"])
        if "objectMarking" in entity:
            del entity["objectMarking"]
            del entity["objectMarkingIds"]
        # ObjectRefs
        if (
            not no_custom_attributes
            and "objects" in entity
            and len(entity["objects"]) > 0
        ):
            entity["object_refs"] = []
            objects_to_get = entity["objects"]  # To do differently
            for entity_object in entity["objects"]:
                if (
                    entity["type"] == "report"
                    and entity_object["entity_type"]
                    not in [
                        "Note",
                        "Report",
                        "Opinion",
                    ]
                    and "stix-ref-relationship" not in entity_object["parent_types"]
                ):
                    entity["object_refs"].append(entity_object["standard_id"])
                elif (
                    entity["type"] == "note"
                    and entity_object["entity_type"]
                    not in [
                        "Note",
                        "Opinion",
                    ]
                    and "stix-ref-relationship" not in entity_object["parent_types"]
                ):
                    entity["object_refs"].append(entity_object["standard_id"])
                elif (
                    entity["type"] == "opinion"
                    and entity_object["entity_type"] not in ["Opinion"]
                    and "stix-ref-relationship" not in entity_object["parent_types"]
                ):
                    entity["object_refs"].append(entity_object["standard_id"])
                elif (
                    entity["type"] == "observed-data"
                    and "stix-ref-relationship" not in entity_object["parent_types"]
                ):
                    entity["object_refs"].append(entity_object["standard_id"])
                elif (
                    entity["type"] == "grouping"
                    and "stix-ref-relationship" not in entity_object["parent_types"]
                ):
                    entity["object_refs"].append(entity_object["standard_id"])
                elif (
                    entity["type"] == "x-opencti-case-incident"
                    and "stix-ref-relationship" not in entity_object["parent_types"]
                ):
                    entity["object_refs"].append(entity_object["standard_id"])
                elif (
                    entity["type"] == "x-opencti-feedback"
                    and "stix-ref-relationship" not in entity_object["parent_types"]
                ):
                    entity["object_refs"].append(entity_object["standard_id"])
                elif (
                    entity["type"] == "x-opencti-case-rfi"
                    and "stix-ref-relationship" not in entity_object["parent_types"]
                ):
                    entity["object_refs"].append(entity_object["standard_id"])
                elif (
                    entity["type"] == "x-opencti-case-rft"
                    and "stix-ref-relationship" not in entity_object["parent_types"]
                ):
                    entity["object_refs"].append(entity_object["standard_id"])
                elif (
                    entity["type"] == "x-opencti-task"
                    and "stix-ref-relationship" not in entity_object["parent_types"]
                ):
                    entity["object_refs"].append(entity_object["standard_id"])
        # OpenCTI permits empty containers, so retain object_refs for consistency with
        # server-side exports (convertObjectReferences emits object_refs: [] for every container).
        if (
            entity["type"] in CONTAINER_STIX_TYPES
            and "object_refs" not in entity
            and "objects" not in entity
        ):
            entity["object_refs"] = []
        if "objects" in entity:
            del entity["objects"]
            del entity["objectsIds"]
        # Stix Sighting Relationship (`sighting` when produced by the backend
        # STIX 2.0 converter, which already outputs `count`)
        if entity["type"] in ("stix-sighting-relationship", "sighting"):
            entity["type"] = "sighting"
            if "attribute_count" in entity:
                entity["count"] = entity.pop("attribute_count")
            # An endpoint the user cannot read is null, and left out of the
            # entity: no ref to it, as for a Stix Core Relationship.
            if "from" in entity:
                from_to_check = entity["from"]["id"]
                relationships_from_filter = self.prepare_id_filters_export(
                    entity_id=from_to_check, access_filter=access_filter
                )
                x = self.opencti.opencti_stix_object_or_stix_relationship.list(
                    filters=relationships_from_filter
                )
                if len(x) > 0:
                    entity["sighting_of_ref"] = entity["from"]["standard_id"]
                    # handle from and to separately like Stix Core Relationship and call 2 requests
                    objects_to_get.append(
                        entity["from"]
                    )  # what happen with unauthorized objects ?
                del entity["from"]
            if "to" in entity:
                to_to_check = [entity["to"]["id"]]
                relationships_to_filter = self.prepare_id_filters_export(
                    entity_id=to_to_check, access_filter=access_filter
                )
                y = self.opencti.opencti_stix_object_or_stix_relationship.list(
                    filters=relationships_to_filter
                )
                if len(y) > 0:
                    entity["where_sighted_refs"] = [entity["to"]["standard_id"]]
                    objects_to_get.append(entity["to"])
                del entity["to"]
        # Stix Core Relationship
        if "from" in entity or "to" in entity:
            entity["type"] = "relationship"
        if "from" in entity:
            from_to_check = entity["from"]["id"]
            relationships_from_filter = self.prepare_id_filters_export(
                entity_id=from_to_check, access_filter=access_filter
            )
            x = self.opencti.opencti_stix_object_or_stix_relationship.list(
                filters=relationships_from_filter
            )
            if len(x) > 0:
                entity["source_ref"] = entity["from"]["standard_id"]
                # handle from and to separately like Stix Core Relationship and call 2 requests
                objects_to_get.append(
                    entity["from"]
                )  # what happen with unauthorized objects ?
            del entity["from"]
        if "to" in entity:
            to_to_check = [entity["to"]["id"]]
            relationships_to_filter = self.prepare_id_filters_export(
                entity_id=to_to_check, access_filter=access_filter
            )
            y = self.opencti.opencti_stix_object_or_stix_relationship.list(
                filters=relationships_to_filter
            )
            if len(y) > 0:
                entity["target_ref"] = entity["to"]["standard_id"]
                objects_to_get.append(entity["to"])
            del entity["to"]
        # Stix Domain Object
        if "attribute_abstract" in entity:
            entity["abstract"] = entity["attribute_abstract"]
            del entity["attribute_abstract"]
        # Stix Cyber Observable
        if "observable_value" in entity:
            del entity["observable_value"]
        if "attribute_key" in entity:
            entity["key"] = entity["attribute_key"]
            del entity["attribute_key"]
        if "attribute_date" in entity:
            entity["date"] = entity["attribute_date"]
            del entity["attribute_date"]
        # Files carrying a marking excluded by the export access filter are not embedded
        excluded_marking_ids = self._get_excluded_marking_ids(access_filter)
        import_files = entity.get("importFiles") or []
        shareable_files = [
            file
            for file in import_files
            if self._is_file_shareable(file, excluded_marking_ids)
        ]
        # Artifact, its payload is its first file
        if entity["type"] == "artifact" and len(import_files) > 0:
            if self._is_file_shareable(import_files[0], excluded_marking_ids):
                first_file_id = import_files[0]["id"]
                file = self.opencti.fetch_opencti_file_by_id(
                    first_file_id, binary=True, serialize=True
                )
                if file:
                    entity["payload_bin"] = file
            else:
                # A stored payload is a copy of this file content
                entity.pop("payload_bin", None)
        # Files
        if len(shareable_files) > 0:
            entity["x_opencti_files"] = []
            for file in shareable_files:
                data = self.opencti.fetch_opencti_file_by_id(
                    file["id"], binary=True, serialize=True
                )
                x_opencti_file = {
                    "name": file["name"],
                    "data": data,
                    "mime_type": file["metaData"]["mimetype"],
                    "version": file["metaData"].get("version", None),
                    "object_marking_refs": [],
                }
                for file_marking_definition in file.get("objectMarking") or []:
                    marking_definition = self._export_marking_definition(
                        file_marking_definition,
                        is_backend_stix_2_0,
                        no_custom_attributes,
                    )
                    self._append_marking_definition(result, marking_definition)
                    x_opencti_file["object_marking_refs"].append(
                        marking_definition["id"]
                    )
                entity["x_opencti_files"].append(x_opencti_file)
        if "importFiles" in entity:
            del entity["importFiles"]
            entity.pop("importFilesIds", None)
        # Marking definitions of the external reference files (see generate_export)
        for external_reference in entity.get("external_references") or []:
            for x_opencti_file in external_reference.get("x_opencti_files") or []:
                for marking_id in x_opencti_file.get("object_marking_refs") or []:
                    if marking_id in self.export_file_marking_definitions:
                        self._append_marking_definition(
                            result,
                            self._export_marking_definition(
                                self.export_file_marking_definitions[marking_id],
                                is_backend_stix_2_0,
                                no_custom_attributes,
                            ),
                        )

        # StixRefRelationship
        # TODO(stix-2-0-migration): DELETE the legacy branch once every entity is migrated.
        if is_backend_stix_2_0:
            # Read once with the access filter, for the rebuild and the removal.
            allowed_nested_refs = None
            if entity["type"] in _STIX_2_0_LEGACY_NESTED_REF_KEYS:
                allowed_nested_refs = self.opencti.stix_nested_ref_relationship.list(
                    fromId=entity["x_opencti_id"], filters=access_filter, getAll=True
                )
                self._rebuild_legacy_nested_refs(entity, allowed_nested_refs)
            # Relationships and sightings have no nested refs: their source
            # and target refs are already checked against the access filter.
            if (
                access_filter is not None
                and entity["type"] not in _STIX_2_0_RELATIONSHIP_TYPES
            ):
                self._remove_nested_refs_excluded_by_filter(
                    entity, access_filter, allowed_nested_refs
                )
        elif entity["type"] == PROCEDURE_STIX_TYPE:
            # The procedure refs are already exported under their own keys
            if access_filter is not None:
                self._remove_nested_refs_excluded_by_filter(
                    entity, access_filter, key_prefixes=_PROCEDURE_NESTED_REF_KEYS
                )
        else:
            self._add_legacy_nested_refs(
                entity,
                self.opencti.stix_nested_ref_relationship.list(
                    fromId=entity["x_opencti_id"], filters=access_filter
                ),
            )
        result.append(entity)

        if mode == "simple":
            if no_custom_attributes:
                del entity["x_opencti_id"]
            return result
        elif mode == "full":
            uuids = [entity["id"]]
            for y in result:
                uuids.append(y["id"])
            # Get security coverage neighbours, with their explicit type so the right reader is
            # used. Declared before the generic refs loop, which would resolve the coverage as a
            # plain Stix-Domain-Object and win the deduplication.
            for security_coverage_result in security_coverage_results:
                objects_to_get.append(
                    {
                        "id": security_coverage_result["id"],
                        "entity_type": "Security-Coverage-Result",
                        "parent_types": ["Stix-Domain-Object"],
                    }
                )
            if security_coverage_result_of is not None:
                objects_to_get.append(
                    {
                        "id": security_coverage_result_of["id"],
                        "entity_type": "Security-Coverage",
                        "parent_types": ["Stix-Domain-Object"],
                    }
                )
            # Get extra refs. Only string values are STIX ids: custom fields
            # can also end with `_ref` or `_refs` and hold other values.
            for key, value in entity.items():
                if key.endswith("_ref"):
                    ref_values = [value]
                elif key.endswith("_refs") and isinstance(value, list):
                    ref_values = value
                else:
                    continue
                for ref_value in ref_values:
                    if not isinstance(ref_value, str):
                        continue
                    if ref_value.split("--")[0] in STIX_CYBER_OBSERVABLE_MAPPING:
                        ref_entity_type = "Stix-Cyber-Observable"
                    else:
                        ref_entity_type = "Stix-Domain-Object"
                    objects_to_get.append(
                        {
                            "id": ref_value,
                            "entity_type": ref_entity_type,
                            "parent_types": [ref_entity_type],
                        }
                    )
            # Get extra relations (from AND to)
            stix_core_relationships = self.opencti.stix_core_relationship.list(
                fromOrToId=entity["x_opencti_id"], getAll=True, filters=access_filter
            )
            for stix_core_relationship in stix_core_relationships:
                objects_to_get.append(
                    stix_core_relationship["to"]
                    if stix_core_relationship["to"]["id"] != entity["x_opencti_id"]
                    else stix_core_relationship["from"]
                )
                relation_object_data = (
                    self.prepare_export(  # ICI -> remove max marking ?
                        entity=self.generate_export(
                            stix_core_relationship,
                            access_filter=access_filter,
                            stix_version=stix_version,
                        ),
                        mode="simple",
                        access_filter=access_filter,
                        stix_version=stix_version,
                    )
                )
                relation_object_bundle = self.filter_objects(
                    uuids, relation_object_data
                )
                uuids = uuids + [x["id"] for x in relation_object_bundle]
                result = result + relation_object_bundle

            # Get sighting
            stix_sighting_relationships = self.opencti.stix_sighting_relationship.list(
                fromOrToId=entity["x_opencti_id"], getAll=True, filters=access_filter
            )
            for stix_sighting_relationship in stix_sighting_relationships:
                objects_to_get.append(
                    stix_sighting_relationship["to"]
                    if stix_sighting_relationship["to"]["id"] != entity["x_opencti_id"]
                    else stix_sighting_relationship["from"]
                )
                relation_object_data = (
                    self.prepare_export(  # ICI -> remove max marking ?
                        entity=self.generate_export(
                            stix_sighting_relationship,
                            access_filter=access_filter,
                            stix_version=stix_version,
                        ),
                        mode="simple",
                        access_filter=access_filter,
                        stix_version=stix_version,
                    )
                )
                relation_object_bundle = self.filter_objects(
                    uuids, relation_object_data
                )
                uuids = uuids + [x["id"] for x in relation_object_bundle]
                result = result + relation_object_bundle

            if no_custom_attributes:
                del entity["x_opencti_id"]
            # Get extra objects
            for entity_object in objects_to_get:
                resolve_type = entity_object["entity_type"]
                if "stix-core-relationship" in entity_object["parent_types"]:
                    resolve_type = "stix-core-relationship"
                if "stix-ref-relationship" in entity_object["parent_types"]:
                    resolve_type = "stix-ref-relationship"
                do_read = self.get_reader(resolve_type)
                query_filters = self.prepare_id_filters_export(
                    entity_object["id"], access_filter
                )
                entity_object_data = do_read(filters=query_filters)
                if entity_object_data is not None:
                    stix_entity_object = self.prepare_export(
                        entity=self.generate_export(
                            entity_object_data,
                            access_filter=access_filter,
                            stix_version=stix_version,
                        ),
                        mode="simple",
                        access_filter=access_filter,
                        stix_version=stix_version,
                    )
                    # Add to result
                    entity_object_bundle = self.filter_objects(
                        uuids, stix_entity_object
                    )
                    uuids = uuids + [x["id"] for x in entity_object_bundle]
                    result = result + entity_object_bundle
            # Get extra reports
            """
            for uuid in uuids:
                if "marking-definition" not in uuid:
                    reports = self.opencti.opencti_stix_object_or_stix_relationship.reports(id=uuid)
                    for report in reports:
                        report_object_data = self.opencti.report.to_stix2(
                            entity=report,
                            mode="simple",
                        )
                        report_object_bundle = self.filter_objects(
                            uuids, report_object_data
                        )
                        uuids = uuids + [x["id"] for x in report_object_bundle]
                        result = result + report_object_bundle
            """

            # Get notes
            # for export_uuid in uuids:
            #    if "marking-definition" not in export_uuid:
            #        notes = self.opencti.opencti_stix_object_or_stix_relationship.notes(
            #            id=export_uuid
            #        )
            #        for note in notes:
            #            note_object_data = self.opencti.note.to_stix2(
            #                entity=note,
            #                mode="simple",
            #            )
            #            note_object_bundle = self.filter_objects(
            #                uuids, note_object_data
            #            )
            #            uuids = uuids + [x["id"] for x in note_object_bundle]
            #            result = result + note_object_bundle

            # Refilter all the reports object refs
            final_result = []
            for result_entity in result:
                if result_entity["type"] in [
                    "report",
                    "note",
                    "opinion",
                    "observed-data",
                    "grouping",
                ]:
                    if "object_refs" in result_entity:
                        result_entity["object_refs"] = [
                            k for k in result_entity["object_refs"] if k in uuids
                        ]
                    final_result.append(result_entity)
                else:
                    final_result.append(result_entity)
            return final_result
        else:
            return []

    def get_stix_bundle_or_object_from_entity_id(
        self,
        entity_type: str,
        entity_id: str,
        mode: str = "simple",
        access_filter: Dict = None,
        no_custom_attributes: bool = False,
        only_entity: bool = False,
        stix_version: Optional[str] = None,
    ) -> Dict:
        """Get a STIX2 bundle or single object from an entity ID.

        :param entity_type: Type of the entity to export
        :type entity_type: str
        :param entity_id: ID of the entity to export
        :type entity_id: str
        :param mode: Export mode - 'simple' or 'full', defaults to 'simple'
        :type mode: str
        :param access_filter: Access filter for the export, defaults to None
        :type access_filter: Dict, optional
        :param no_custom_attributes: Whether to exclude custom attributes, defaults to False
        :type no_custom_attributes: bool, optional
        :param only_entity: If True, return only the entity object instead of a bundle
        :type only_entity: bool, optional
        :param stix_version: ``STIX_VERSION_2_0`` to use the backend STIX 2.0
            converter for the migrated types, defaults to None (legacy converter)
        :type stix_version: str, optional
        :return: STIX2 bundle dictionary or single STIX2 object if only_entity is True
        :rtype: Dict
        """
        bundle = {
            "type": "bundle",
            "id": "bundle--" + str(uuid.uuid4()),
            "objects": [],
        }
        do_read = self.get_reader(entity_type)
        entity = do_read(id=entity_id, withFiles=(mode == "full"))
        if entity is None:
            self.opencti.app_logger.error(
                "Cannot export entity (not found)", {"id": entity_id}
            )
            return bundle
        entity_standard_id = entity["standard_id"]
        stix_objects = self.prepare_export(
            entity=self.generate_export(
                entity,
                no_custom_attributes,
                access_filter=access_filter,
                stix_version=stix_version,
            ),
            mode=mode,
            access_filter=access_filter,
            no_custom_attributes=no_custom_attributes,
            stix_version=stix_version,
        )
        if stix_objects is not None:
            bundle["objects"].extend(stix_objects)
        self._rewrite_embedded_image_uris_in_bundle_for_export(bundle)
        if only_entity:
            return [e for e in bundle["objects"] if e.get("id") == entity_standard_id][
                0
            ]
        return bundle

    # Please use get_stix_bundle_or_object_from_entity_id instead
    @deprecated("Use get_stix_bundle_or_object_from_entity_id instead")
    def export_entity(
        self,
        entity_type: str,
        entity_id: str,
        mode: str = "simple",
        access_filter: Dict = None,
        no_custom_attributes: bool = False,
        only_entity: bool = False,
    ) -> Dict:
        """Export an entity as a STIX2 bundle.

        .. deprecated::
            Use :meth:`get_stix_bundle_or_object_from_entity_id` instead.

        :param entity_type: Type of the entity to export
        :type entity_type: str
        :param entity_id: ID of the entity to export
        :type entity_id: str
        :param mode: Export mode - 'simple' or 'full', defaults to 'simple'
        :type mode: str
        :param access_filter: Access filter for the export, defaults to None
        :type access_filter: Dict, optional
        :param no_custom_attributes: Whether to exclude custom attributes, defaults to False
        :type no_custom_attributes: bool, optional
        :param only_entity: If True, return only the entity object instead of a bundle
        :type only_entity: bool, optional
        :return: STIX2 bundle dictionary or single STIX2 object
        :rtype: Dict
        """
        return self.get_stix_bundle_or_object_from_entity_id(
            entity_type=entity_type,
            entity_id=entity_id,
            mode=mode,
            access_filter=access_filter,
            no_custom_attributes=no_custom_attributes,
            only_entity=only_entity,
        )

    def export_entities_list(
        self,
        entity_type: str,
        search: Dict = None,
        filters: Dict = None,
        orderBy: str = None,
        orderMode: str = None,
        getAll: bool = True,
        withFiles: bool = False,
    ) -> List[Dict]:
        """List entities for export based on type and filters.

        :param entity_type: Type of entities to list
        :type entity_type: str
        :param search: Search parameters, defaults to None
        :type search: Dict, optional
        :param filters: Filter parameters, defaults to None
        :type filters: Dict, optional
        :param orderBy: Field to order results by, defaults to None
        :type orderBy: str, optional
        :param orderMode: Order direction ('asc' or 'desc'), defaults to None
        :type orderMode: str, optional
        :param getAll: Whether to get all results, defaults to True
        :type getAll: bool, optional
        :param withFiles: Whether to include files in the export, defaults to False
        :type withFiles: bool, optional
        :return: List of entity dictionaries
        :rtype: List[Dict]
        """
        if IdentityTypes.has_value(entity_type):
            entity_type = "Identity"

        if LocationTypes.has_value(entity_type):
            entity_type = "Location"

        if StixCyberObservableTypes.has_value(entity_type):
            entity_type = "Stix-Cyber-Observable"

        if entity_type == "Container":
            entity_type = "Stix-Domain-Object"

        # List
        lister = {
            "Stix-Core-Object": self.opencti.stix_core_object.list,
            "Stix-Domain-Object": self.opencti.stix_domain_object.list,
            "Attack-Pattern": self.opencti.attack_pattern.list,
            "Campaign": self.opencti.campaign.list,
            "Channel": self.opencti.channel.list,
            "Event": self.opencti.event.list,
            "Note": self.opencti.note.list,
            "Observed-Data": self.opencti.observed_data.list,
            "Opinion": self.opencti.opinion.list,
            "Report": self.opencti.report.list,
            "Grouping": self.opencti.grouping.list,
            "Case-Incident": self.opencti.case_incident.list,
            "Feedback": self.opencti.feedback.list,
            "Case-Rfi": self.opencti.case_rfi.list,
            "Case-Rft": self.opencti.case_rft.list,
            "Task": self.opencti.task.list,
            "Course-Of-Action": self.opencti.course_of_action.list,
            "Data-Component": self.opencti.data_component.list,
            "Data-Source": self.opencti.data_source.list,
            "Identity": self.opencti.identity.list,
            "Indicator": self.opencti.indicator.list,
            "Infrastructure": self.opencti.infrastructure.list,
            "Intrusion-Set": self.opencti.intrusion_set.list,
            "Location": self.opencti.location.list,
            "Language": self.opencti.language.list,
            "Malware": self.opencti.malware.list,
            "Malware-Analysis": self.opencti.malware_analysis.list,
            "Threat-Actor": self.opencti.threat_actor_group.list,
            "Threat-Actor-Group": self.opencti.threat_actor_group.list,
            "Threat-Actor-Individual": self.opencti.threat_actor_individual.list,
            "Tool": self.opencti.tool.list,
            "Narrative": self.opencti.narrative.list,
            "Vulnerability": self.opencti.vulnerability.list,
            "Incident": self.opencti.incident.list,
            "Stix-Cyber-Observable": self.opencti.stix_cyber_observable.list,
            "stix-sighting-relationship": self.opencti.stix_sighting_relationship.list,
            "stix-core-relationship": self.opencti.stix_core_relationship.list,
        }
        do_list = lister.get(
            entity_type, lambda **kwargs: self.unknown_type({"type": entity_type})
        )

        if getAll and (orderBy is None or orderBy == "_score"):
            orderBy = "created_at"
            if orderMode is None:
                orderMode = "desc"

        # noinspection PyTypeChecker
        return do_list(
            search=search,
            filters=filters,
            orderBy=orderBy,
            orderMode=orderMode,
            getAll=getAll,
            withFiles=withFiles,
        )

    def export_list(
        self,
        entity_type: str,
        search: Dict = None,
        filters: Dict = None,
        order_by: str = None,
        order_mode: str = None,
        mode: str = "simple",
        access_filter: Dict = None,
        stix_version: Optional[str] = None,
    ) -> Dict:
        """Export a list of entities as a STIX2 bundle.

        :param entity_type: Type of entities to export
        :type entity_type: str
        :param search: Search parameters, defaults to None
        :type search: Dict, optional
        :param filters: Filter parameters, defaults to None
        :type filters: Dict, optional
        :param order_by: Field to order results by, defaults to None
        :type order_by: str, optional
        :param order_mode: Order direction ('asc' or 'desc'), defaults to None
        :type order_mode: str, optional
        :param mode: Export mode - 'simple' or 'full', defaults to 'simple'
        :type mode: str
        :param access_filter: Access filter for the export, defaults to None
        :type access_filter: Dict, optional
        :param stix_version: ``STIX_VERSION_2_0`` to use the backend STIX 2.0
            converter for the migrated types, defaults to None (legacy converter)
        :type stix_version: str, optional
        :return: STIX2 bundle containing all exported entities
        :rtype: Dict
        """
        bundle = {
            "type": "bundle",
            "id": "bundle--" + str(uuid.uuid4()),
            "objects": [],
        }
        filter_groups = []
        if filters is not None:
            filter_groups.append(filters)
        if access_filter is not None:
            filter_groups.append(access_filter)
        export_query_filter = {
            "mode": "and",
            "filterGroups": filter_groups,
            "filters": [],
        }
        entities_list = self.export_entities_list(
            entity_type=entity_type,
            search=search,
            filters=export_query_filter,
            orderBy=order_by,
            orderMode=order_mode,
            getAll=True,
            withFiles=(mode == "full"),
        )
        if entities_list is not None:
            uuids = []
            for entity in entities_list:
                entity_bundle = self.prepare_export(
                    entity=self.generate_export(
                        entity, access_filter=access_filter, stix_version=stix_version
                    ),
                    mode=mode,
                    access_filter=access_filter,
                    stix_version=stix_version,
                )
                if entity_bundle is not None:
                    entity_bundle_filtered = self.filter_objects(uuids, entity_bundle)
                    for x in entity_bundle_filtered:
                        uuids.append(x["id"])
                    bundle["objects"] = bundle["objects"] + entity_bundle_filtered
        self._rewrite_embedded_image_uris_in_bundle_for_export(bundle)
        return bundle

    def export_selected(
        self,
        entities_list: List[dict],
        mode: str = "simple",
        access_filter: Dict = None,
        stix_version: Optional[str] = None,
    ) -> Dict:
        """Export selected entities as a STIX2 bundle.

        :param entities_list: List of entities to export
        :type entities_list: List[dict]
        :param mode: Export mode ('simple' or 'full'), defaults to 'simple'
        :type mode: str
        :param access_filter: Access filter for the export
        :type access_filter: Dict
        :param stix_version: ``STIX_VERSION_2_0`` to use the backend STIX 2.0
            converter for the migrated types, defaults to None (legacy converter)
        :type stix_version: str, optional
        :return: STIX2 bundle containing exported entities
        :rtype: Dict
        """
        bundle = {
            "type": "bundle",
            "id": "bundle--" + str(uuid.uuid4()),
            "objects": [],
        }

        uuids = []
        for entity in entities_list:
            entity_bundle = self.prepare_export(
                entity=self.generate_export(
                    entity, access_filter=access_filter, stix_version=stix_version
                ),
                mode=mode,
                access_filter=access_filter,
                stix_version=stix_version,
            )
            if entity_bundle is not None:
                entity_bundle_filtered = self.filter_objects(uuids, entity_bundle)
                for x in entity_bundle_filtered:
                    uuids.append(x["id"])
                bundle["objects"] = (
                    bundle["objects"] + entity_bundle_filtered
                )  # unsupported operand type(s) for +: 'dict' and 'list'

            self._rewrite_embedded_image_uris_in_bundle_for_export(bundle)
        return bundle

    def apply_patch_files(self, item):
        """Apply file patches to an item.

        :param item: Item containing file patch operations
        :type item: dict
        """
        field_patch = self.opencti.get_attribute_in_extension(
            "opencti_field_patch", item
        )
        if field_patch is None:
            field_patch = item["opencti_field_patch"]
        field_patch_files = next(
            (op for op in field_patch if op["key"] == "x_opencti_files"), None
        )
        item_id = self.opencti.get_attribute_in_extension("id", item)
        if item_id is None:
            item_id = item["id"]
        do_add_file = self.opencti.stix_domain_object.add_file
        if StixCyberObservableTypes.has_value(item["type"]):
            do_add_file = self.opencti.stix_cyber_observable.add_file
        elif item["type"] == "external-reference":
            do_add_file = self.opencti.external_reference.add_file
        if field_patch_files is not None:
            for file in field_patch_files["value"]:
                if "data" in file:
                    do_add_file(
                        id=item_id,
                        file_name=file["name"],
                        version=file.get("version", None),
                        data=base64.b64decode(file["data"]),
                        fileMarkings=file.get("object_marking_refs", None),
                        mime_type=file.get("mime_type", None),
                        no_trigger_import=file.get("no_trigger_import", False),
                        embedded=file.get("embedded", False),
                    )

    def apply_patch(self, item):
        """Apply field patches to an item.

        :param item: Item containing field patch operations
        :type item: dict
        """
        field_patch = self.opencti.get_attribute_in_extension(
            "opencti_field_patch", item
        )
        if field_patch is None:
            field_patch = item["opencti_field_patch"]
        field_patch_without_files = [
            op for op in field_patch if op["key"] != "x_opencti_files"
        ]
        item_id = self.opencti.get_attribute_in_extension("id", item)
        if item_id is None:
            item_id = item["id"]
        if len(field_patch_without_files) > 0:
            if item["type"] == "relationship":
                self.opencti.stix_core_relationship.update_field(
                    id=item_id, input=field_patch_without_files
                )
            elif item["type"] == "sighting":
                self.opencti.stix_sighting_relationship.update_field(
                    id=item_id, input=field_patch_without_files
                )
            elif StixCyberObservableTypes.has_value(item["type"]):
                self.opencti.stix_cyber_observable.update_field(
                    id=item_id, input=field_patch_without_files
                )
            elif item["type"] == "external-reference":
                self.opencti.external_reference.update_field(
                    id=item_id, input=field_patch_without_files
                )
            elif item["type"] == "indicator":
                self.opencti.indicator.update_field(
                    id=item_id, input=field_patch_without_files
                )
            elif item["type"] == "notification":
                self.opencti.notification.update_field(
                    id=item_id, input=field_patch_without_files
                )
            elif item["type"] == "user":
                self.opencti.user.update_field(
                    id=item_id, input=field_patch_without_files
                )
            else:
                self.opencti.stix_domain_object.update_field(
                    id=item_id, input=field_patch_without_files
                )
        self.apply_patch_files(item)

    def rule_apply(self, item, bundle_id):
        """Apply a rule to an item.

        :param item: Item to apply the rule to
        :type item: dict
        """
        rule_id = self.opencti.get_attribute_in_extension("opencti_rule", item)
        if rule_id is None:
            rule_id = item["opencti_rule"]
        self.opencti.stix_core_object.rule_apply_async(
            element_id=item["id"], rule_id=rule_id, execution_id=bundle_id
        )

    def rule_clear(self, item):
        """Clear a rule from an item.

        :param item: Item to clear the rule from
        :type item: dict
        """
        rule_id = self.opencti.get_attribute_in_extension("opencti_rule", item)
        if rule_id is None:
            rule_id = item["opencti_rule"]
        self.opencti.stix_core_object.rule_clear(element_id=item["id"], rule_id=rule_id)

    def rules_rescan(self, item, bundle_id):
        """Rescan rules for an item.

        :param item: Item to rescan rules for
        :type item: dict
        """
        self.opencti.stix_core_object.rule_rescan_async(
            element_id=item["id"], execution_id=bundle_id
        )

    def organization_share(self, item):
        """Share an item with organizations.

        :param item: Item to share
        :type item: dict
        """
        organization_ids = self.opencti.get_attribute_in_extension(
            "sharing_organization_ids", item
        )
        if organization_ids is None:
            organization_ids = item["sharing_organization_ids"]
        sharing_direct_container = self.opencti.get_attribute_in_extension(
            "sharing_direct_container", item
        )
        if sharing_direct_container is None:
            sharing_direct_container = item["sharing_direct_container"]

        if item["type"] == "relationship":
            self.opencti.stix_core_relationship.organization_share(
                item["id"], organization_ids, sharing_direct_container
            )
        elif item["type"] == "sighting":
            self.opencti.stix_sighting_relationship.organization_share(
                item["id"], organization_ids, sharing_direct_container
            )
        else:
            # Element is considered stix core object
            self.opencti.stix_core_object.organization_share(
                item["id"], organization_ids, sharing_direct_container
            )

    def organization_unshare(self, item):
        """Unshare an item from organizations.

        :param item: Item to unshare
        :type item: dict
        """
        organization_ids = self.opencti.get_attribute_in_extension(
            "sharing_organization_ids", item
        )
        if organization_ids is None:
            organization_ids = item["sharing_organization_ids"]
        sharing_direct_container = self.opencti.get_attribute_in_extension(
            "sharing_direct_container", item
        )
        if sharing_direct_container is None:
            sharing_direct_container = item["sharing_direct_container"]
        if item["type"] == "relationship":
            self.opencti.stix_core_relationship.organization_unshare(
                item["id"], organization_ids, sharing_direct_container
            )
        elif item["type"] == "sighting":
            self.opencti.stix_sighting_relationship.organization_unshare(
                item["id"], organization_ids, sharing_direct_container
            )
        else:
            # Element is considered stix core object
            self.opencti.stix_core_object.organization_unshare(
                item["id"], organization_ids, sharing_direct_container
            )

    def element_add_organizations(self, item):
        """Add organizations to an element.

        :param item: Item to add organizations to
        :type item: dict
        :raises ValueError: If the operation is not compatible with the item type
        """
        organization_ids = self.opencti.get_attribute_in_extension(
            "organization_ids", item
        )
        if organization_ids is None:
            organization_ids = item["organization_ids"]
        if item["type"] == "user":
            for organization_id in organization_ids:
                self.opencti.user.add_organization(
                    id=item["id"], organization_id=organization_id
                )
        else:
            raise ValueError(
                "Add organizations operation not compatible with type",
                {"type": item["type"]},
            )

    def element_remove_organizations(self, item):
        """Remove organizations from an element.

        :param item: Item to remove organizations from
        :type item: dict
        :raises ValueError: If the operation is not compatible with the item type
        """
        organization_ids = self.opencti.get_attribute_in_extension(
            "organization_ids", item
        )
        if organization_ids is None:
            organization_ids = item["organization_ids"]
        if item["type"] == "user":
            for organization_id in organization_ids:
                self.opencti.user.delete_organization(
                    id=item["id"], organization_id=organization_id
                )
        else:
            raise ValueError(
                "Remove organizations operation not compatible with type",
                {"type": item["type"]},
            )

    def element_add_groups(self, item):
        """Add groups to an element.

        :param item: Item to add groups to
        :type item: dict
        :raises ValueError: If the operation is not compatible with the item type
        """
        group_ids = self.opencti.get_attribute_in_extension("group_ids", item)
        if group_ids is None:
            group_ids = item["group_ids"]
        if item["type"] == "user":
            for group_id in group_ids:
                self.opencti.user.add_membership(id=item["id"], group_id=group_id)
        else:
            raise ValueError(
                "Add groups operation not compatible with type", {"type": item["type"]}
            )

    def element_remove_groups(self, item):
        """Remove groups from an element.

        :param item: Item to remove groups from
        :type item: dict
        :raises ValueError: If the operation is not compatible with the item type
        """
        group_ids = self.opencti.get_attribute_in_extension("group_ids", item)
        if group_ids is None:
            group_ids = item["group_ids"]
        if item["type"] == "user":
            for group_id in group_ids:
                self.opencti.user.delete_membership(id=item["id"], group_id=group_id)
        else:
            raise ValueError(
                "Remove groups operation not compatible with type",
                {"type": item["type"]},
            )

    def send_email(self, item):
        """Send an email for an item.

        :param item: Item to send email for
        :type item: dict
        :raises ValueError: If the operation is not supported for the item type
        """
        template_id = self.opencti.get_attribute_in_extension("template_id", item)
        if template_id is None:
            template_id = item["template_id"]
        if item["type"] == "user":
            self.opencti.user.send_mail(id=item["id"], template_id=template_id[0])
        else:
            raise ValueError(
                "Not supported opencti_operation for this type",
                {"type": item["type"]},
            )

    def enroll_playbook(self, item):
        playbook_id = self.opencti.get_attribute_in_extension("playbook_id", item)
        if playbook_id is None:
            playbook_id = item.get("playbook_id")
        entity_id = self.opencti.get_attribute_in_extension("id", item)
        if entity_id is None:
            entity_id = item.get("id")
        if playbook_id and entity_id:
            self.opencti.playbook.playbook_execute(
                playbook_id=playbook_id, entity_id=entity_id
            )

    def element_operation_delete(self, item, operation):
        """Delete an element.

        :param item: Item to delete
        :type item: dict
        :param operation: Delete operation type ('delete' or 'delete_force')
        :type operation: str
        :raises ValueError: If the delete operation fails or helper not found
        """
        # If data is stix, just use the generic stix function for deletion
        force_delete = operation == "delete_force"
        if item["type"] == "relationship":
            self.opencti.stix_core_relationship.delete(id=item["id"])
        elif item["type"] == "external-reference":
            self.opencti.external_reference.delete(item["id"])
        elif item["type"] == "sighting":
            self.opencti.stix_sighting_relationship.delete(id=item["id"])
        elif item["type"] == "security-coverage":
            self.opencti.security_coverage.delete(id=item["id"])
        elif item["type"] in STIX_META_OBJECTS:
            self.opencti.stix.delete(id=item["id"], force_delete=force_delete)
        elif item["type"] in list(STIX_CYBER_OBSERVABLE_MAPPING.keys()):
            self.opencti.stix_cyber_observable.delete(id=item["id"])
        elif item["type"] in STIX_CORE_OBJECTS:
            self.opencti.stix_core_object.delete(id=item["id"])
        else:
            # Element is not knowledge we need to use the right api
            stix_helper = self.get_internal_helper().get(item["type"])
            if stix_helper and hasattr(stix_helper, "delete"):
                stix_helper.delete(id=item["id"], item=item)
            else:
                raise ValueError(
                    "Delete operation or not found stix helper", {"type": item["type"]}
                )

    def element_remove_from_draft(self, item):
        """Remove an element from draft.

        :param item: Item to remove from draft
        :type item: dict
        """
        if item["type"] == "relationship":
            self.opencti.stix_core_relationship.remove_from_draft(id=item["id"])
        elif item["type"] == "sighting":
            self.opencti.stix_sighting_relationship.remove_from_draft(id=item["id"])
        else:
            # Element is considered stix core object
            self.opencti.stix_core_object.remove_from_draft(id=item["id"])

    def apply_opencti_operation(self, item, operation, bundle_id):
        """Apply an OpenCTI operation to an item.

        :param item: Item to apply the operation to
        :type item: dict
        :param operation: Operation to apply (delete, restore, merge, patch, etc.)
        :type operation: str
        :raises ValueError: If the operation is not supported
        """
        if operation == "delete" or operation == "delete_force":
            self.element_operation_delete(item=item, operation=operation)
        elif operation == "revert_draft":
            self.element_remove_from_draft(item=item)
        elif operation == "restore":
            self.opencti.trash.restore(item["id"])
        elif operation == "enroll_playbook":
            self.enroll_playbook(item=item)
        elif operation == "merge":
            target_id = self.opencti.get_attribute_in_extension("merge_target_id", item)
            if target_id is None:
                target_id = item["merge_target_id"]
            source_ids = self.opencti.get_attribute_in_extension(
                "merge_source_ids", item
            )
            if source_ids is None:
                source_ids = item["merge_source_ids"]
            self.opencti.stix.merge(id=target_id, object_ids=source_ids)
        elif operation == "patch":
            self.apply_patch(item=item)
        elif operation == "pir_flag_element":
            element_id = item["id"]
            pir_input = item["input"]
            self.opencti.pir.pir_flag_element(id=element_id, input=pir_input)
        elif operation == "pir_unflag_element":
            element_id = item["id"]
            pir_input = item["input"]
            self.opencti.pir.pir_unflag_element(id=element_id, input=pir_input)
        elif operation == "rule_apply":
            self.rule_apply(item=item, bundle_id=bundle_id)
        elif operation == "rule_clear":
            self.rule_clear(item=item)
        elif operation == "rules_rescan":
            self.rules_rescan(item=item, bundle_id=bundle_id)
        elif operation == "share":
            self.organization_share(item=item)
        elif operation == "unshare":
            self.organization_unshare(item=item)
        elif operation == "clear_access_restriction":
            self.opencti.stix_core_object.clear_access_restriction(
                element_id=item["id"]
            )
        elif operation == "add_related_covered_entities":
            security_coverage_result_id = self.opencti.get_attribute_in_extension(
                "security_coverage_result_id", item
            )
            relationships_config = (
                self.opencti.get_attribute_in_extension("relationships_config", item)
                or {}
            )
            raw_coverages = relationships_config.get("coverage_information") or []
            coverage_information = [
                cov for cov in raw_coverages if "coverage_score" in cov
            ]
            self.opencti.stix_core_relationship.create(
                fromId=security_coverage_result_id,
                toId=item["id"],
                relationship_type="has-covered",
                description=(
                    self.opencti.stix2.convert_markdown(
                        relationships_config["description"]
                    )
                    if "description" in relationships_config
                    else None
                ),
                start_time=(
                    relationships_config["start_time"]
                    if "start_time" in relationships_config
                    else None
                ),
                stop_time=(
                    relationships_config["stop_time"]
                    if "stop_time" in relationships_config
                    else None
                ),
                coverage_information=coverage_information,
                confidence=(
                    relationships_config["confidence"]
                    if "confidence" in relationships_config
                    else None
                ),
                createdBy=(
                    relationships_config["createdBy"]
                    if "createdBy" in relationships_config
                    else None
                ),
                objectMarking=(
                    relationships_config["objectMarking"]
                    if "objectMarking" in relationships_config
                    else None
                ),
                objectLabel=(
                    relationships_config["objectLabel"]
                    if "objectLabel" in relationships_config
                    else None
                ),
                externalReferences=(
                    relationships_config["externalReferences"]
                    if "externalReferences" in relationships_config
                    else None
                ),
            )
        elif operation == "enrichment":
            connector_ids = self.opencti.get_attribute_in_extension(
                "connector_ids", item
            )
            if connector_ids is None:
                connector_ids = item["connector_ids"]
            investigation_id = self.opencti.get_attribute_in_extension(
                "investigation_id", item
            )
            self.opencti.stix_core_object.ask_enrichments(
                element_id=item["id"],
                connector_ids=connector_ids,
                investigation_id=investigation_id,
            )
        elif operation == "add_organizations":
            self.element_add_organizations(item)
        elif operation == "remove_organizations":
            self.element_remove_organizations(item)
        elif operation == "add_groups":
            self.element_add_groups(item)
        elif operation == "remove_groups":
            self.element_remove_groups(item)
        elif operation == "send_email":
            self.send_email(item=item)
        else:
            raise ValueError(
                "Not supported opencti_operation",
                {"operation": operation},
            )

    def import_item(
        self,
        item,
        update: bool = False,
        types: List = None,
        work_id: str = None,
        bundle_id: str = None,
    ):
        """Import a single STIX2 item into OpenCTI.

        :param item: STIX2 item to import
        :type item: dict
        :param update: Whether to force-merge entities that ambiguously match multiple
            existing records during creation, defaults to False. OpenCTI always upserts
            data by standard id/hash regardless of this flag; it only affects the rare
            case where a single incoming entity matches more than one existing entity.
        :type update: bool, optional
        :param types: List of STIX2 types to filter, defaults to None
        :type types: List, optional
        :param work_id: Work ID for tracking import progress, defaults to None
        :type work_id: str, optional
        :return: True on success
        :rtype: bool
        """
        is_inferred = self.opencti.get_attribute_in_extension("is_inferred", item)
        opencti_operation = self.opencti.get_attribute_in_extension(
            "opencti_operation", item
        )
        if is_inferred:
            self.opencti.app_logger.debug(
                "Ignoring inferred item during import",
                {"id": item["id"], "type": item["type"]},
            )
        elif opencti_operation is not None:
            self.apply_opencti_operation(item, opencti_operation, bundle_id)
        elif "opencti_operation" in item:
            self.apply_opencti_operation(item, item["opencti_operation"], bundle_id)
        elif item["type"] == "relationship":
            # Import relationship
            self.import_relationship(item, update, types)
        elif item["type"] == "sighting":
            # region Resolve the to
            to_ids = []
            if "x_opencti_where_sighted_refs" in item:
                for where_sighted_ref in item["x_opencti_where_sighted_refs"]:
                    to_ids.append(where_sighted_ref)
            elif "where_sighted_refs" in item:
                for where_sighted_ref in item["where_sighted_refs"]:
                    to_ids.append(where_sighted_ref)
            # endregion
            # region Resolve the from
            from_id = None
            if "x_opencti_sighting_of_ref" in item:
                from_id = item["x_opencti_sighting_of_ref"]
            elif "sighting_of_ref" in item:
                from_id = item["sighting_of_ref"]
            # endregion
            # region create the sightings
            if len(to_ids) > 0:
                if from_id:
                    for to_id in to_ids:
                        self.import_sighting(item, from_id, to_id, update)
                # Import observed_data_refs
                if "observed_data_refs" in item:
                    for observed_data_ref in item["observed_data_refs"]:
                        for to_id in to_ids:
                            self.import_sighting(item, observed_data_ref, to_id, update)
            # endregion
        elif item["type"] == "label":
            stix_ids = self.opencti.get_attribute_in_extension("stix_ids", item)
            self.opencti.label.create(
                stix_id=item["id"],
                value=item["value"],
                color=item["color"],
                x_opencti_stix_ids=stix_ids,
                update=update,
            )
        elif item["type"] == "vocabulary":
            stix_ids = self.opencti.get_attribute_in_extension("stix_ids", item)
            self.opencti.vocabulary.create(
                stix_id=item["id"],
                name=item["name"],
                category=item["category"],
                description=(item["description"] if "description" in item else None),
                aliases=item["aliases"] if "aliases" in item else None,
                parent_name=self.opencti.get_attribute_in_extension(
                    "parent_name", item
                ),
                x_opencti_stix_ids=stix_ids,
                update=update,
            )
        elif item["type"] == "external-reference":
            stix_ids = self.opencti.get_attribute_in_extension("stix_ids", item)
            self.opencti.external_reference.create(
                stix_id=item["id"],
                source_name=(item["source_name"] if "source_name" in item else None),
                url=item["url"] if "url" in item else None,
                external_id=(item["external_id"] if "external_id" in item else None),
                description=(item["description"] if "description" in item else None),
                x_opencti_stix_ids=stix_ids,
                update=update,
            )
        elif item["type"] == "kill-chain-phase":
            stix_ids = self.opencti.get_attribute_in_extension("stix_ids", item)
            self.opencti.kill_chain_phase.create(
                stix_id=item["id"],
                kill_chain_name=item["kill_chain_name"],
                phase_name=item["phase_name"],
                x_opencti_order=item["order"] if "order" in item else 0,
                x_opencti_stix_ids=stix_ids,
                update=update,
            )
        elif StixCyberObservableTypes.has_value(item["type"]):
            if types is None or len(types) == 0:
                self.import_observable(item, update, types)
            elif item["type"] in types or "observable" in types:
                self.import_observable(item, update, types)
        else:
            # Check the scope
            if item["type"] == "marking-definition" or types is None or len(types) == 0:
                self.import_object(item, update, types)
            # Handle identity & location if part of the scope
            elif item["type"] in types:
                self.import_object(item, update, types)
            else:
                # Specific OpenCTI scopes
                if item["type"] == "identity":
                    if "identity_class" in item:
                        if ("class" in types or "sector" in types) and item[
                            "identity_class"
                        ] == "class":
                            self.import_object(item, update, types)
                        elif item["identity_class"] in types:
                            self.import_object(item, update, types)
                elif item["type"] == "location":
                    if "x_opencti_location_type" in item:
                        if item["x_opencti_location_type"].lower() in types:
                            self.import_object(item, update, types)
                    elif (
                        self.opencti.get_attribute_in_extension("location_type", item)
                        is not None
                    ):
                        if (
                            self.opencti.get_attribute_in_extension(
                                "location_type", item
                            ).lower()
                            in types
                        ):
                            self.import_object(item, update, types)
        if work_id is not None:
            self.opencti.work.report_expectation(work_id, None)
        bundles_success_counter.add(1)
        return True

    def _report_expectation_item_error(self, work_id: Optional[str], item, error: str):
        """Report an item-level import error as a work expectation.

        :param work_id: Work ID for tracking import progress, no-op when None
        :type work_id: str, optional
        :param item: STIX2 item that failed to be imported
        :type item: dict
        :param error: error message to report in the work status
        :type error: str
        """
        if work_id is None:
            return
        item_str = json.dumps(item)
        self.opencti.work.report_expectation(
            work_id,
            {
                "error": error,
                "source": (
                    item_str
                    if len(item_str) < MAX_REPORTED_SOURCE_LENGTH
                    else "Bundle too large"
                ),
            },
        )

    def import_item_with_retries(
        self,
        item,
        update: bool = False,
        types: List = None,
        work_id: str = None,
        bundle_id: str = None,
    ):
        """Import a single STIX2 item with automatic retry on failures.

        Handles various error types including timeouts, lock errors, missing references,
        and bad gateway errors with appropriate retry strategies.

        :param item: STIX2 item to import
        :type item: dict
        :param update: Whether to force-merge entities that ambiguously match multiple
            existing records during creation, defaults to False. OpenCTI always upserts
            data by standard id/hash regardless of this flag; it only affects the rare
            case where a single incoming entity matches more than one existing entity.
        :type update: bool, optional
        :param types: List of STIX2 types to filter, defaults to None
        :type types: List, optional
        :param work_id: Work ID for tracking import progress, defaults to None
        :type work_id: str, optional
        :return: None on success, the failed item on permanent failure
        :rtype: dict or None
        """
        processing_count = 0
        worker_logger = self.opencti.logger_class("worker")
        error_msg = ""
        while processing_count <= MAX_PROCESSING_COUNT:
            try:
                self.opencti.set_retry_number(processing_count)
                self.import_item(item, update, types, work_id, bundle_id)
                return None
            except (RequestException, Timeout):
                bundles_timeout_error_counter.add(1)
                error_msg = "A connection error or timeout occurred"
                worker_logger.warning(error_msg)
                # Platform is under heavy load: wait for unlock & retry almost indefinitely.
                sleep_jitter = round(random.uniform(10, 30), 2)
                time.sleep(sleep_jitter)
                processing_count += 1
            except Exception as ex:  # pylint: disable=broad-except
                error = str(ex)
                error_msg = traceback.format_exc()
                in_retry = processing_count < PROCESSING_COUNT
                # Platform is under heavy load, wait for unlock & retry indefinitely.
                if ERROR_TYPE_LOCK in error_msg:
                    bundles_lock_error_counter.add(1)
                    sleep_jitter = round(random.uniform(1, 3), 2)
                    time.sleep(sleep_jitter)
                    processing_count += 1
                # Platform detects a missing reference and have to retry
                elif ERROR_TYPE_MISSING_REFERENCE in error_msg and in_retry:
                    bundles_missing_reference_error_counter.add(1)
                    # attempt is 1-based: 1 = first retry, PROCESSING_COUNT = last one
                    bundles_missing_reference_retry_attempt_counter.add(
                        1, {"attempt": processing_count + 1}
                    )
                    time.sleep(missing_ref_retry_delay(processing_count))
                    processing_count += 1
                # A bad gateway error occurs
                elif ERROR_TYPE_BAD_GATEWAY in error_msg:
                    worker_logger.error(
                        "Message reprocess for bad gateway",
                        {"count": processing_count},
                    )
                    bundles_bad_gateway_error_counter.add(1)
                    time.sleep(60)
                    processing_count += 1
                # Request timeout error occurs
                elif ERROR_TYPE_TIMEOUT in error_msg:
                    worker_logger.error(
                        "Message reprocess for request timed out",
                        {"count": processing_count},
                    )
                    bundles_timed_out_error_counter.add(1)
                    time.sleep(60)
                    processing_count += 1
                # A draft lock error occurs
                elif ERROR_TYPE_DRAFT_LOCK in error_msg:
                    bundles_technical_error_counter.add(1)
                    if work_id is not None:
                        self.opencti.work.api.set_draft_id("")
                        self.opencti.work.report_expectation(
                            work_id,
                            {
                                "error": error,
                                "source": "Draft in read only",
                            },
                        )
                    return None
                # A work not alive error occurs
                elif ERROR_TYPE_WORK_NOT_ALIVE in error_msg:
                    worker_logger.info(
                        "Message skipped because work is no longer alive",
                    )
                    return None
                # Platform does not know what to do and raises an error:
                # That also works for missing reference with too much execution
                else:
                    bundles_technical_error_counter.add(1)
                    # Some functional errors are caused by the data itself
                    # (malformed observable, invalid indicator pattern, ...):
                    # retrying would fail the same way and nothing can be done at
                    # platform level, so they are logged as warnings.
                    is_expected_functional_error = any(
                        doc_code in error_msg
                        for doc_code in EXPECTED_FUNCTIONAL_ERROR_DOC_CODES
                    )
                    if is_expected_functional_error:
                        worker_logger.warning(
                            "Functional error during bundle import",
                            {"error": error},
                        )
                    else:
                        worker_logger.error(
                            "Unrecognized error during bundle import",
                            {"error": error},
                        )
                    # In both cases the item is rejected and must appear in the work status
                    self._report_expectation_item_error(work_id, item, error)
                    return None

        max_retry_error_message = "Max number of retries reached, please see error logs of workers for more details. Bundle will be sent to dead letter queue."
        worker_logger.error(max_retry_error_message)
        self._report_expectation_item_error(work_id, item, max_retry_error_message)
        item["rejection_info"] = {
            "reject_reason": "MAX_RETRY",
            "last_error_msg": error_msg,
        }
        return item

    def import_bundle(
        self,
        stix_bundle: Dict,
        update: bool = False,
        types: List = None,
        work_id: str = None,
        objects_max_refs: int = 0,
    ) -> Tuple[list, list]:
        """Import a complete STIX2 bundle into OpenCTI.

        :param stix_bundle: STIX2 bundle dictionary to import
        :type stix_bundle: Dict
        :param update: Whether to force-merge entities that ambiguously match multiple
            existing records during creation, defaults to False. OpenCTI always upserts
            data by standard id/hash regardless of this flag; it only affects the rare
            case where a single incoming entity matches more than one existing entity.
        :type update: bool, optional
        :param types: List of STIX2 types to filter, defaults to None
        :type types: List, optional
        :param work_id: Work ID for tracking import progress, defaults to None
        :type work_id: str, optional
        :param objects_max_refs: Maximum number of object references allowed; objects exceeding
            this limit will be rejected. Set to 0 to disable the limit.
        :type objects_max_refs: int, optional
        :return: Tuple of (list of successfully imported elements, list of failed/too-large elements)
        :rtype: Tuple[list, list]
        :raises ValueError: If the bundle is not properly formatted or empty
        """
        worker_logger = self.opencti.logger_class("worker")
        # Check if the bundle is correctly formatted
        if "type" not in stix_bundle or stix_bundle["type"] != "bundle":
            raise ValueError("JSON data type is not a STIX2 bundle")
        if "objects" not in stix_bundle or len(stix_bundle["objects"]) == 0:
            raise ValueError("JSON data objects is empty")
        event_version = (
            stix_bundle["x_opencti_event_version"]
            if "x_opencti_event_version" in stix_bundle
            else None
        )

        stix2_splitter = OpenCTIStix2Splitter(logger=self.opencti.app_logger)
        _, incompatible_elements, bundles = (
            stix2_splitter.split_bundle_with_expectations(
                stix_bundle, False, event_version
            )
        )

        # Report every element ignored during bundle splitting
        if work_id is not None:
            for incompatible_element in incompatible_elements:
                self.opencti.work.report_expectation(
                    work_id,
                    {
                        "error": "Incompatible element in bundle",
                        "source": "Element "
                        + incompatible_element["id"]
                        + " is incompatible and couldn't be processed",
                    },
                )

        # Import every element in a specific order
        imported_elements = []
        too_large_elements_bundles = []
        for bundle in bundles:
            bundle_id = bundle["id"]
            for item in bundle["objects"]:
                # If item is considered too large, meaning that it has a number of refs higher than inputted objects_max_refs, do not import it
                nb_refs = OpenCTIStix2Utils.compute_object_refs_number(item)
                if 0 < objects_max_refs <= nb_refs:
                    too_large_element_message = "Too large element in bundle"
                    worker_logger.warning(too_large_element_message)
                    item["rejection_info"] = {
                        "reject_reason": "ELEMENT_TOO_LARGE",
                        "objects_max_refs": objects_max_refs,
                    }
                    self.opencti.work.report_expectation(
                        work_id,
                        {
                            "error": too_large_element_message,
                            "source": "Element "
                            + item["id"]
                            + " is too large and couldn't be processed",
                        },
                    )
                    too_large_elements_bundles.append(item)
                else:
                    failed_item = self.import_item_with_retries(
                        item, update, types, work_id, bundle_id
                    )
                    if failed_item is not None:
                        too_large_elements_bundles.append(failed_item)
                    else:
                        imported_elements.append(
                            {"id": item["id"], "type": item["type"]}
                        )

        return imported_elements, too_large_elements_bundles

    @staticmethod
    def put_attribute_in_extension(
        stix_object, extension_id, key, value, multiple=False
    ) -> any:
        """Add or update an attribute in a STIX object's extension.

        :param stix_object: STIX object to modify
        :type stix_object: dict
        :param extension_id: ID of the extension to add the attribute to
        :type extension_id: str
        :param key: Attribute key name
        :type key: str
        :param value: Attribute value to set
        :type value: any
        :param multiple: If True, append value to a list; if False, replace the value
        :type multiple: bool
        :return: Modified STIX object
        :rtype: dict
        """
        if ("x_opencti_" + key) in stix_object:
            del stix_object["x_opencti_" + key]
        if ("x_mitre_" + key) in stix_object:
            del stix_object["x_mitre_" + key]
        if "extensions" not in stix_object:
            stix_object["extensions"] = {}
        if extension_id not in stix_object["extensions"]:
            stix_object["extensions"][extension_id] = {}
        if key in stix_object["extensions"][extension_id]:
            if multiple:
                stix_object["extensions"][extension_id][key].append(value)
            else:
                stix_object["extensions"][extension_id][key] = value
        else:
            if multiple:
                stix_object["extensions"][extension_id][key] = [value]
            else:
                stix_object["extensions"][extension_id][key] = value
        return stix_object
