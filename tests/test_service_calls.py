# Copyright (c) 2026, International Committee of the Red Cross and contributors
# For license information, please see license.txt

import traceback
from types import SimpleNamespace

import jwt
import pytest
import requests

from frappe_sso_guard.services import service_calls
from frappe_sso_guard.services.idp import SSONotConfiguredError, TokenRequestError
from frappe_sso_guard.services.service_calls import (
	UserNotConnectedError,
	call_instance,
	call_instance_as_user,
	get_service_token,
)

ISSUER = "https://keycloak.example.org/realms/frappe"
TOKEN_ENDPOINT = ISSUER + "/protocol/openid-connect/token"
SECRET = "synthetic-secret"
PEER_URL = "https://peer.example.org/api/method/ping"
PERSON = "person@example.org"
# Only read on the calling side, which leaves checking its signature to the other instance.
PERSON_TOKEN = jwt.encode({"sub": "person-subject"}, key=None, algorithm="none")


@pytest.fixture
def token_endpoint(mock_frappe, mocker):
	mock_frappe.conf = {
		"sso_issuer": ISSUER,
		"sso_service_client_id": "calling-instance",
		"sso_service_client_secret": SECRET,
	}
	mocker.patch.object(
		service_calls, "get_openid_configuration", return_value={"token_endpoint": TOKEN_ENDPOINT}
	)
	mocker.patch.object(service_calls, "get_idp_type", return_value="Keycloak")
	post = mocker.patch.object(service_calls.requests, "post")
	post.return_value.status_code = 200
	post.return_value.json.return_value = {"access_token": "token-1", "expires_in": 300}
	return post


def test_token_is_kept_until_the_margin_before_its_expiry(mock_frappe, token_endpoint):
	assert get_service_token("peer") == "token-1"
	key = f"sso_service_token:{ISSUER}:calling-instance:peer"
	mock_frappe.cache.set_value.assert_called_once_with(
		key, "token-1", expires_in_sec=300 - service_calls.EXPIRY_MARGIN_SECONDS
	)
	assert token_endpoint.call_args.kwargs["data"]["scope"] == "peer"


def test_a_kept_token_is_used_without_asking_again(mock_frappe, token_endpoint):
	mock_frappe.cache.get_value.return_value = "kept-token"
	assert get_service_token("peer") == "kept-token"
	token_endpoint.assert_not_called()
	# Never the request's own copy, which outlives the token.
	assert mock_frappe.cache.get_value.call_args.kwargs == {"expires": True, "use_local_cache": False}


def test_entra_id_asks_for_the_default_scope(mocker, token_endpoint):
	mocker.patch.object(service_calls, "get_idp_type", return_value="Entra ID")
	get_service_token("api://peer")
	assert token_endpoint.call_args.kwargs["data"]["scope"] == "api://peer/.default"


def test_a_short_lived_token_is_not_kept(mock_frappe, token_endpoint):
	token_endpoint.return_value.json.return_value = {"access_token": "token-1", "expires_in": 45}
	get_service_token("peer")
	mock_frappe.cache.set_value.assert_not_called()


def test_without_a_secret_nothing_is_asked(mock_frappe, token_endpoint):
	mock_frappe.conf.pop("sso_service_client_secret")
	with pytest.raises(SSONotConfiguredError):
		get_service_token("peer")
	token_endpoint.assert_not_called()


def test_a_refusal_does_not_repeat_the_secret(token_endpoint):
	token_endpoint.return_value.status_code = 401
	with pytest.raises(TokenRequestError) as refused:
		get_service_token("peer")
	assert SECRET not in str(refused.value)
	token_endpoint.side_effect = requests.ConnectionError(SECRET)
	with pytest.raises(TokenRequestError) as refused:
		get_service_token("peer")
	assert SECRET not in str(refused.value)
	assert SECRET not in "".join(traceback.format_exception(refused.value))


def test_an_unusable_discovery_document_is_a_token_request_error(mocker, token_endpoint):
	mocker.patch.object(
		service_calls, "get_openid_configuration", side_effect=ValueError("names another issuer")
	)
	with pytest.raises(TokenRequestError):
		get_service_token("peer")
	token_endpoint.assert_not_called()


def test_a_401_replaces_the_token_once(mock_frappe, mocker, token_endpoint):
	request = mocker.patch.object(service_calls.requests, "request")
	request.side_effect = [mocker.Mock(status_code=401), mocker.Mock(status_code=401)]
	assert call_instance("GET", PEER_URL, "peer").status_code == 401
	assert request.call_count == 2
	mock_frappe.cache.delete_value.assert_called_once_with(
		f"sso_service_token:{ISSUER}:calling-instance:peer"
	)


@pytest.fixture
def connected_app(mock_frappe, mocker):
	"""The Connected App, whose Token Cache holds a live token for the signed-in person, who is bound here."""
	mock_frappe.session = SimpleNamespace(user=PERSON)
	app = mock_frappe.get_doc.return_value
	app.get_token_cache.return_value.get_password.return_value = PERSON_TOKEN
	app.get_active_token.return_value.get_password.return_value = PERSON_TOKEN
	mocker.patch.object(service_calls, "get_idp_type", return_value="Keycloak")
	mocker.patch.object(service_calls, "get_provider_key", return_value="provider")
	mocker.patch.object(service_calls, "get_bound_users", return_value=[PERSON])
	return app


def test_the_persons_own_token_replaces_any_authorization_header(mocker, connected_app):
	request = mocker.patch.object(service_calls.requests, "request")
	headers = {"Accept": "application/json", "Authorization": "Basic other"}
	call_instance_as_user("GET", PEER_URL, "peer", headers=headers)
	connected_app.get_active_token.assert_called_once_with(PERSON)
	service_calls.get_bound_users.assert_called_once_with("provider", "person-subject")
	assert request.call_args.kwargs["headers"] == {
		"Accept": "application/json",
		"Authorization": f"Bearer {PERSON_TOKEN}",
	}


def test_without_a_usable_token_nothing_is_sent(mocker, connected_app):
	request = mocker.patch.object(service_calls.requests, "request")
	connected_app.get_token_cache.return_value = None
	with pytest.raises(UserNotConnectedError, match="has not connected"):
		call_instance_as_user("GET", PEER_URL, "peer")
	connected_app.get_active_token.assert_not_called()

	connected_app.get_token_cache.return_value = mocker.Mock(**{"get_password.return_value": PERSON_TOKEN})
	# Frappe could not refresh it.
	connected_app.get_active_token.return_value = None
	with pytest.raises(UserNotConnectedError, match="could not be refreshed"):
		call_instance_as_user("GET", PEER_URL, "peer", user="other@example.org")
	connected_app.get_active_token.assert_called_with("other@example.org")
	request.assert_not_called()


@pytest.mark.parametrize("bound_users", [["other@example.org"], [], [PERSON, "other@example.org"]])
def test_a_token_issued_for_someone_else_is_not_sent(mocker, connected_app, bound_users):
	request = mocker.patch.object(service_calls.requests, "request")
	service_calls.get_bound_users.return_value = bound_users
	with pytest.raises(UserNotConnectedError, match="issued for someone else"):
		call_instance_as_user("GET", PEER_URL, "peer")
	request.assert_not_called()


def test_a_token_that_names_nobody_is_not_sent(mocker, connected_app):
	request = mocker.patch.object(service_calls.requests, "request")
	connected_app.get_active_token.return_value.get_password.return_value = "not-a-token"
	with pytest.raises(UserNotConnectedError, match="issued for someone else"):
		call_instance_as_user("GET", PEER_URL, "peer")
	request.assert_not_called()
