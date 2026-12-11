"""Tests for the connector service account token (auto_create_service_account).

The token returned by `user.create_token` has no `name`, only `token_id` and
`plaintext_token`, so the first start (user created) must not look tokens up
by name.
"""

from unittest import TestCase
from unittest.mock import MagicMock

from pycti.connector.opencti_connector_helper import OpenCTIConnectorHelper

TOKEN_NAME = "Connector auto generated token"
GROUP_ID = "group--connectors"


def make_helper():
    helper = OpenCTIConnectorHelper.__new__(OpenCTIConnectorHelper)
    helper.connect_name = "ThreatFox"
    helper.connect_auto_create_service_account_confidence_level = 100
    return helper


def make_api(user):
    api = MagicMock()
    api.user.read.return_value = user
    api.user.create.return_value = {"id": "user-created"}
    # Shape of the `userAdminTokenAdd` mutation result: no `name`
    api.user.create_token.return_value = {
        "token_id": "token-new",
        "plaintext_token": "plaintext-new",
    }
    return api


class TestServiceAccountToken(TestCase):

    def test_first_start_creates_the_user_and_one_token(self):
        api = make_api(user=None)

        token = make_helper()._service_account_token(api, GROUP_ID)

        assert token == "plaintext-new"
        create = api.user.create.call_args.kwargs
        assert create["name"] == "[C] ThreatFox"
        assert create["user_email"] == "threatfox@connector.octi.filigran.io"
        assert create["groups"] == [GROUP_ID]
        assert create["user_service_account"] is True
        assert create["user_confidence_level"]["max_confidence"] == 100
        api.user.create_token.assert_called_once_with(
            user_id="user-created", token_name=TOKEN_NAME
        )
        api.user.remove_token.assert_not_called()

    def test_existing_user_gets_its_auto_generated_token_renewed(self):
        api = make_api(
            user={
                "id": "user-existing",
                "api_tokens": [
                    {"id": "token-manual", "name": "Manual token"},
                    {"id": "token-old", "name": TOKEN_NAME},
                ],
            }
        )

        token = make_helper()._service_account_token(api, GROUP_ID)

        assert token == "plaintext-new"
        api.user.create.assert_not_called()
        api.user.remove_token.assert_called_once_with(
            user_id="user-existing", token_id="token-old"
        )
        api.user.create_token.assert_called_once_with(
            user_id="user-existing", token_name=TOKEN_NAME
        )

    def test_existing_user_without_tokens_gets_a_new_one(self):
        api = make_api(user={"id": "user-existing", "api_tokens": None})

        token = make_helper()._service_account_token(api, GROUP_ID)

        assert token == "plaintext-new"
        api.user.remove_token.assert_not_called()
        api.user.create_token.assert_called_once_with(
            user_id="user-existing", token_name=TOKEN_NAME
        )
