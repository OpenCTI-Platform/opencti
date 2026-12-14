# coding: utf-8
"""Unit tests of the vocabulary parent_name on import (#20377).

A system subcategory names its category in parent_name. The platform exports it
in the OpenCTI extension of the vocabulary STIX object: the import must send it
in vocabularyAdd, else a synchronized platform loses the link.
"""

from unittest.mock import MagicMock

import pytest

from pycti import OpenCTIApiClient
from pycti.entities.opencti_vocabulary import Vocabulary
from pycti.utils.opencti_stix2 import OpenCTIStix2

OCTI_EXTENSION = "extension-definition--ea279b3e-5c71-4632-ac08-831c66a786ba"


def _vocabulary_item(extension):
    return {
        "id": "vocabulary--11111111-1111-4111-8111-111111111111",
        "type": "vocabulary",
        "spec_version": "2.1",
        "name": "AI_GATEWAY",
        "category": "system_subcategory_ov",
        "description": "Gateway in front of AI models",
        "aliases": [],
        "extensions": {OCTI_EXTENSION: {"extension_type": "new-sdo", **extension}},
    }


@pytest.fixture
def opencti_stix2():
    client = OpenCTIApiClient(
        "http://localhost:4000",
        "test-token",
        ssl_verify=False,
        perform_health_check=False,
    )
    client.vocabulary.create = MagicMock()
    yield OpenCTIStix2(client)
    client.session.close()


def test_import_sends_the_parent_name_of_the_extension(opencti_stix2):
    opencti_stix2.import_item(
        _vocabulary_item({"parent_name": "SECURITY_PLATFORM"}), update=True
    )

    kwargs = opencti_stix2.opencti.vocabulary.create.call_args.kwargs
    assert kwargs["parent_name"] == "SECURITY_PLATFORM"
    assert kwargs["category"] == "system_subcategory_ov"
    assert kwargs["update"] is True


def test_import_without_parent_name_sends_none(opencti_stix2):
    opencti_stix2.import_item(_vocabulary_item({}))

    kwargs = opencti_stix2.opencti.vocabulary.create.call_args.kwargs
    assert kwargs["parent_name"] is None


def _created_input(**kwargs):
    opencti = MagicMock()
    opencti.query.return_value = {"data": {"vocabularyAdd": {"id": "vocabulary-id"}}}
    Vocabulary(opencti).create(
        name="AI_GATEWAY", category="system_subcategory_ov", **kwargs
    )
    return opencti.query.call_args.args[1]["input"]


def test_create_sends_the_parent_name():
    assert _created_input(parent_name="SECURITY_PLATFORM")["parent_name"] == (
        "SECURITY_PLATFORM"
    )


def test_create_leaves_out_an_unset_parent_name():
    # A platform older than parent_name has no such field in VocabularyAddInput
    assert "parent_name" not in _created_input()
