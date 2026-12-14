# Copyright (c) 2026, International Committee of the Red Cross and contributors
# For license information, please see license.txt

import traceback

import pytest
import requests

from frappe_sso_guard.services import service_calls
from frappe_sso_guard.services.idp import SSONotConfiguredError, TokenRequestError
from frappe_sso_guard.services.service_calls import call_instance, call_instance_on_behalf, get_service_token

ISSUER = "https://keycloak.example.org/realms/frappe"
TOKEN_ENDPOINT = ISSUER + "/protocol/openid-connect/token"
SECRET = "synthetic-secret"


@pytest.fixture
def token_endpoint(mock_frappe, mocker):
	mock_frappe.conf = {
		"sso_issuer": ISSUER,
		"sso_service_client_id": "calling-instance",
		"sso_service_client_secret": SECRET,
	}
	mocker.patch(
		"frappe_sso_guard.services.idp.get_openid_configuration",
		return_value={"token_endpoint": TOKEN_ENDPOINT},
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
	mocker.patch(
		"frappe_sso_guard.services.idp.get_openid_configuration",
		side_effect=ValueError("names another issuer"),
	)
	with pytest.raises(TokenRequestError):
		get_service_token("peer")
	token_endpoint.assert_not_called()


def test_a_401_replaces_the_token_once(mock_frappe, mocker, token_endpoint):
	request = mocker.patch.object(service_calls.requests, "request")
	request.side_effect = [mocker.Mock(status_code=401), mocker.Mock(status_code=401)]
	assert call_instance("GET", "https://peer.example.org/api/method/ping", "peer").status_code == 401
	assert request.call_count == 2
	mock_frappe.cache.delete_value.assert_called_once_with(
		f"sso_service_token:{ISSUER}:calling-instance:peer"
	)


def test_a_call_on_behalf_refused_with_401_is_sent_once_more_with_a_new_token(mocker):
	tokens = mocker.patch.object(service_calls, "get_token_on_behalf", side_effect=["stale", "fresh"])
	forget = mocker.patch.object(service_calls, "forget_token_on_behalf")
	request = mocker.patch.object(service_calls.requests, "request")
	request.side_effect = [mocker.Mock(status_code=401), mocker.Mock(status_code=200)]

	reply = call_instance_on_behalf("GET", "https://peer.example.org/api/method/ping", "peer")

	assert reply.status_code == 200
	assert [call.args for call in tokens.call_args_list] == [("peer",), ("peer",)]
	forget.assert_called_once_with("peer")
	assert [call.kwargs["headers"]["Authorization"] for call in request.call_args_list] == [
		"Bearer stale",
		"Bearer fresh",
	]


def test_a_call_on_behalf_replaces_any_authorization_the_caller_gave(mocker):
	mocker.patch.object(service_calls, "get_token_on_behalf", return_value="person-token")
	request = mocker.patch.object(service_calls.requests, "request")
	request.return_value.status_code = 200
	call_instance_on_behalf(
		"POST", "https://peer.example.org/api/method/ping", "peer", headers={"Authorization": "x", "X-A": "1"}
	)
	assert request.call_args.kwargs["headers"] == {"Authorization": "Bearer person-token", "X-A": "1"}
