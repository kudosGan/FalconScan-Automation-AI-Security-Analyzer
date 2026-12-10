"""Secret-looking setting names, including camelCase ones."""
import json

import pytest

import agentscan
import dispatch


@pytest.mark.parametrize("name", ["password", "partner_password", "partnerPassword", "dbPwd", "clientSecret", "myApiKey", "accessToken",
                                  "smtpCredentials", "PartnerPassword"])
def test_secret_names(name):
    assert agentscan.SECRET_KEY.search(name)


@pytest.mark.parametrize("name", ["passwordPolicy", "secretName", "tokenEndpoint", "nodeCredentialType", "nextPageToken",
                                  "continuationToken", "syncToken", "pageToken", "maxTokens", "compass"])
def test_names_that_are_not_secrets(name):
    assert not agentscan.SECRET_KEY.search(name)


def test_camel_case_password_in_a_bot_file():
    text = json.dumps({"commands": [{"command": "Variable", "name": "partnerPassword", "value": "PandaTest-fake-pw-8841"}]})
    found = dispatch.scan_any("Panda Test Bot.bot", dispatch.wrap_text("Panda Test Bot.bot", text))["findings"]
    assert [f for f in found if "credential" in f["title"].lower()]
    assert "PandaTest-fake-pw-8841" not in json.dumps(found)
