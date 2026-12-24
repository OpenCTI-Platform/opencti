# coding: utf-8

import json
import uuid

from stix2.canonicalization.Canonicalize import canonicalize

from pycti.utils.opencti_stix2_utils import build_custom_field_values_input


class Hunt:
    """Main Hunt class for OpenCTI

    Manages hunts in the OpenCTI platform: what is searched, where and over
    which period. What a hunt found stays in the platform.

    :param opencti: instance of :py:class:`~pycti.api.opencti_api_client.OpenCTIApiClient`
    :type opencti: OpenCTIApiClient
    """

    def __init__(self, opencti):
        """Initialize the Hunt instance.

        :param opencti: OpenCTI API client instance
        :type opencti: OpenCTIApiClient
        """
        self.opencti = opencti
        self.properties = """
            customFieldValues {
                field_id
                field_name
                int_value
                float_value
                string_value
                boolean_value
                date_value
                select_value
                select_values
            }
            id
            name
            standard_id
            entity_type
            parent_types
            spec_version
            created_at
            updated_at
            created
            modified
            description
            hypothesis
            hunt_period_days
            confidence
            revoked
            createdBy {
                ... on Identity {
                    id
                    standard_id
                    entity_type
                    parent_types
                    spec_version
                    identity_class
                    name
                    description
                    roles
                    contact_information
                    x_opencti_aliases
                    created
                    modified
                    objectLabel {
                        id
                        value
                        color
                    }
                }
                ... on Organization {
                    x_opencti_organization_type
                    x_opencti_reliability
                }
                ... on Individual {
                    x_opencti_firstname
                    x_opencti_lastname
                }
            }
            objectMarking {
                id
                standard_id
                entity_type
                definition_type
                definition
                created
                modified
                x_opencti_order
                x_opencti_color
            }
            objectLabel {
                id
                value
                color
            }
            externalReferences {
                edges {
                    node {
                        id
                        standard_id
                        entity_type
                        source_name
                        description
                        url
                        hash
                        external_id
                        created
                        modified
                    }
                }
            }
        """

    @staticmethod
    def generate_id(name, starts_from_refs):
        """Generate a STIX ID for a Hunt.

        :param name: the name of the hunt
        :type name: str
        :param starts_from_refs: the standard IDs of the objects it starts from
        :type starts_from_refs: list
        :return: STIX ID for the hunt
        :rtype: str
        """
        data = {
            "name": name.lower().strip(),
            "huntStartsFrom": ",".join(sorted(starts_from_refs)),
        }
        data = canonicalize(data, utf8=False)
        id = str(uuid.uuid5(uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7"), data))
        return "hunt--" + id

    @staticmethod
    def generate_id_from_data(data):
        """Generate a STIX ID from hunt data.

        :param data: Dictionary containing 'name' and 'starts_from_refs' keys
        :type data: dict
        :return: STIX ID for the hunt
        :rtype: str
        """
        return Hunt.generate_id(data["name"], data["starts_from_refs"])

    def list(self, **kwargs):
        """List Hunt objects.

        :param filters: the filters to apply
        :param search: the search keyword
        :param first: return the first n rows from the after ID (or the beginning if not set)
        :param after: ID of the first row for pagination
        :return: List of Hunt objects
        :rtype: list
        """
        filters = kwargs.get("filters", None)
        search = kwargs.get("search", None)
        first = kwargs.get("first", 100)
        after = kwargs.get("after", None)
        order_by = kwargs.get("orderBy", None)
        order_mode = kwargs.get("orderMode", None)
        custom_attributes = kwargs.get("customAttributes", None)
        get_all = kwargs.get("getAll", False)
        with_pagination = kwargs.get("withPagination", False)

        self.opencti.app_logger.info(
            "Listing Hunt with filters", {"filters": json.dumps(filters)}
        )
        query = (
            """
                query Hunts($filters: FilterGroup, $search: String, $first: Int, $after: ID, $orderBy: HuntsOrdering, $orderMode: OrderingMode) {
                    hunts(filters: $filters, search: $search, first: $first, after: $after, orderBy: $orderBy, orderMode: $orderMode) {
                        edges {
                            node {
                                """
            + (custom_attributes if custom_attributes is not None else self.properties)
            + """
                        }
                    }
                    pageInfo {
                        startCursor
                        endCursor
                        hasNextPage
                        hasPreviousPage
                        globalCount
                    }
                }
            }
        """
        )
        result = self.opencti.query(
            query,
            {
                "filters": filters,
                "search": search,
                "first": first,
                "after": after,
                "orderBy": order_by,
                "orderMode": order_mode,
            },
        )

        if get_all:
            final_data = []
            data = self.opencti.process_multiple(result["data"]["hunts"])
            final_data = final_data + data
            while result["data"]["hunts"]["pageInfo"]["hasNextPage"]:
                after = result["data"]["hunts"]["pageInfo"]["endCursor"]
                self.opencti.app_logger.info("Listing Hunt", {"after": after})
                result = self.opencti.query(
                    query,
                    {
                        "filters": filters,
                        "search": search,
                        "first": first,
                        "after": after,
                        "orderBy": order_by,
                        "orderMode": order_mode,
                    },
                )
                data = self.opencti.process_multiple(result["data"]["hunts"])
                final_data = final_data + data
            return final_data
        else:
            return self.opencti.process_multiple(
                result["data"]["hunts"], with_pagination
            )

    def read(self, **kwargs):
        """Read a Hunt object.

        :param id: the id of the Hunt
        :type id: str
        :param filters: the filters to apply if no id provided
        :type filters: dict
        :param customAttributes: custom attributes to return
        :type customAttributes: str
        :return: Hunt object
        :rtype: dict or None
        """
        id = kwargs.get("id", None)
        filters = kwargs.get("filters", None)
        custom_attributes = kwargs.get("customAttributes", None)
        if id is not None:
            self.opencti.app_logger.info("Reading Hunt", {"id": id})
            query = (
                """
                    query Hunts($id: String!) {
                        hunt(id: $id) {
                            """
                + (
                    custom_attributes
                    if custom_attributes is not None
                    else self.properties
                )
                + """
                    }
                }
             """
            )
            result = self.opencti.query(query, {"id": id})
            return self.opencti.process_multiple_fields(result["data"]["hunt"])
        elif filters is not None:
            result = self.list(filters=filters)
            if len(result) > 0:
                return result[0]
            else:
                return None
        else:
            self.opencti.app_logger.error(
                "[opencti_hunt] Missing parameters: id or filters"
            )
            return None

    def create(self, **kwargs):
        """Create a Hunt object.

        :param name: the name of the hunt (required)
        :type name: str
        :param huntStartsFrom: the IDs of the objects it starts from (required)
        :type huntStartsFrom: list
        :param hypothesis: (optional) what the hunt expects to find, and why
        :type hypothesis: str
        :param hunt_period_days: (optional) number of days searched
        :type hunt_period_days: int
        :param huntLooksFor: (optional) the IDs of the attack patterns looked for
        :type huntLooksFor: list
        :param huntScope: (optional) the IDs of the security platforms searched
        :type huntScope: list
        :param update: (optional) whether to update the hunt if it exists
        :type update: bool
        :return: Hunt object
        :rtype: dict or None

        The other arguments are the ones shared by all domain objects.
        """
        name = kwargs.get("name", None)
        starts_from = kwargs.get("huntStartsFrom", None)
        if name is None or not starts_from:
            self.opencti.app_logger.error(
                "[opencti_hunt] Missing parameters: name or huntStartsFrom"
            )
            return None

        self.opencti.app_logger.info("Creating Hunt", {"name": name})
        optional_keys = [
            "description",
            "hypothesis",
            "hunt_period_days",
            "huntLooksFor",
            "huntScope",
            "createdBy",
            "objectMarking",
            "objectLabel",
            "objectOrganization",
            "externalReferences",
            "confidence",
            "revoked",
            "created",
            "modified",
            "x_opencti_stix_ids",
            "x_opencti_workflow_id",
            "x_opencti_modified_at",
            "files",
            "filesMarkings",
            "noTriggerImport",
            "embedded",
        ]
        hunt_input = {key: kwargs.get(key, None) for key in optional_keys}
        hunt_input.update(
            {
                "stix_id": kwargs.get("stix_id", None),
                "name": name,
                "huntStartsFrom": starts_from,
                "customFieldValues": build_custom_field_values_input(
                    kwargs.get("custom_field_values", None),
                    kwargs.get("custom_properties", None),
                    self.opencti.app_logger,
                ),
                "update": kwargs.get("update", False),
            }
        )
        query = """
            mutation HuntAdd($input: HuntAddInput!) {
                huntAdd(input: $input) {
                    id
                    standard_id
                    entity_type
                    parent_types
                }
            }
        """
        result = self.opencti.query(query, {"input": hunt_input})
        return self.opencti.process_multiple_fields(result["data"]["huntAdd"])

    def import_from_stix2(self, **kwargs):
        """Import a Hunt from a STIX2 object.

        :param stixObject: the STIX2 hunt object
        :type stixObject: dict
        :param extras: extra parameters including created_by_id, object_marking_ids, etc.
        :type extras: dict
        :param update: whether to update if the entity already exists
        :type update: bool
        :return: Hunt object
        :rtype: dict or None
        """
        stix_object = kwargs.get("stixObject", None)
        extras = kwargs.get("extras", {})
        update = kwargs.get("update", False)
        if stix_object is None:
            self.opencti.app_logger.error(
                "[opencti_hunt] Missing parameters: stixObject"
            )
            return None

        # Search in extensions
        for key, extension_key in {
            "x_opencti_stix_ids": "stix_ids",
            "x_opencti_granted_refs": "granted_refs",
            "x_opencti_workflow_id": "workflow_id",
            "x_opencti_modified_at": "modified_at",
        }.items():
            if key not in stix_object:
                stix_object[key] = self.opencti.get_attribute_in_extension(
                    extension_key, stix_object
                )

        return self.create(
            stix_id=stix_object["id"],
            name=stix_object["name"],
            description=(
                self.opencti.stix2.convert_markdown(stix_object["description"])
                if stix_object.get("description")
                else None
            ),
            hypothesis=stix_object.get("hypothesis"),
            hunt_period_days=stix_object.get("hunt_period_days"),
            huntStartsFrom=stix_object.get("starts_from_refs"),
            huntLooksFor=stix_object.get("looks_for_refs"),
            huntScope=stix_object.get("hunt_scope_refs"),
            createdBy=extras.get("created_by_id"),
            objectMarking=extras.get("object_marking_ids"),
            objectLabel=extras.get("object_label_ids"),
            externalReferences=extras.get("external_references_ids"),
            objectOrganization=stix_object["x_opencti_granted_refs"],
            custom_field_values=extras.get("custom_field_values"),
            confidence=stix_object.get("confidence"),
            revoked=stix_object.get("revoked"),
            created=stix_object.get("created"),
            modified=stix_object.get("modified"),
            x_opencti_stix_ids=stix_object["x_opencti_stix_ids"],
            x_opencti_workflow_id=stix_object["x_opencti_workflow_id"],
            x_opencti_modified_at=stix_object["x_opencti_modified_at"],
            files=extras.get("files"),
            filesMarkings=extras.get("filesMarkings"),
            noTriggerImport=extras.get("noTriggerImport"),
            embedded=extras.get("embedded"),
            update=update,
        )

    def delete(self, **kwargs):
        """Delete a Hunt object, with its runs.

        :param id: the hunt id
        :type id: str
        """
        id = kwargs.get("id", None)
        if id is None:
            self.opencti.app_logger.error("[opencti_hunt] Missing parameters: id")
            return None
        self.opencti.app_logger.info("Deleting Hunt", {"id": id})
        query = """
            mutation HuntDelete($id: ID!) {
                huntDelete(id: $id)
            }
        """
        self.opencti.query(query, {"id": id})
