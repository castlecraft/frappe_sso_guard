# Copyright (c) 2026, International Committee of the Red Cross and contributors
# For license information, please see license.txt

import json
import time

import pytest

from frappe_sso_guard.services import on_behalf
from frappe_sso_guard.services.idp import TokenRequestError
from frappe_sso_guard.services.on_behalf import (
	JWT_BEARER,
	TOKEN_EXCHANGE,
	SignInRequiredError,
	get_token_on_behalf,
	keep_sign_in_tokens,
)

ISSUER = "https://keycloak.example.org/realms/frappe"
SESSION_END = "2999-01-01T00:00:00+00:00"


class TokenEndpoint:
	"""Renews and exchanges the person's token, or refuses each grant with the errors it is given."""

	def __init__(self):
		self.requests: list[dict] = []
		self.refusals: dict[str, list[str | None]] = {}

	def __call__(self, token_endpoint, data):
		self.requests.append(data)
		if errors := self.refusals.get(data["grant_type"]):
			error = errors.pop(0)
			raise TokenRequestError(f"refused {error}", error)
		renewed = sum(request["grant_type"] == "refresh_token" for request in self.requests)
		token = f"renewed-{renewed}" if data["grant_type"] == "refresh_token" else "exchanged"
		return {"access_token": token, "expires_in": 300}, 300

	def grants(self) -> list[str]:
		return [request["grant_type"] for request in self.requests]


@pytest.fixture
def idp(mock_frappe, mocker):
	"""On-behalf calls on, a Redis that is a dict, and the person signed in to session sid-1."""
	mock_frappe.conf = {"sso_issuer": ISSUER, "sso_on_behalf_calls": 1}
	mock_frappe.session.user = "person@example.org"
	mock_frappe.session.sid = "sid-1"
	redis: dict[str, str] = {}
	mock_frappe.cache.get_value.side_effect = lambda key, **kw: redis.get(key)
	mock_frappe.cache.set_value.side_effect = lambda key, value, **kw: redis.__setitem__(key, value)
	mock_frappe.cache.delete_value.side_effect = lambda key: redis.pop(key, None)
	mocker.patch.object(on_behalf, "encrypt", side_effect=lambda text: f"encrypted:{text}")
	mocker.patch.object(on_behalf, "decrypt", side_effect=lambda text: text.removeprefix("encrypted:"))
	mocker.patch.object(on_behalf, "get_token_endpoint", return_value=ISSUER + "/token")
	mocker.patch.object(
		on_behalf, "get_oauth_keys", return_value={"client_id": "sign-in", "client_secret": "s"}
	)
	mocker.patch.object(on_behalf, "get_idp_type", return_value="Keycloak")
	endpoint = TokenEndpoint()
	mocker.patch.object(on_behalf, "request_token", side_effect=endpoint)
	endpoint.redis = redis
	return endpoint


def sign_in(expires_in: int = 300, refresh_token: str | None = "refresh"):
	tokens = {"access_token": "sign-in", "refresh_token": refresh_token, "expires_in": expires_in}
	keep_sign_in_tokens(tokens, "provider", ISSUER, SESSION_END)


def renewed_while_waiting(mock_frappe):
	"""The next time this request waits for the session's lock, another request of the session renews."""
	acquire = mock_frappe.cache.lock.return_value.acquire

	def wait():
		acquire.side_effect = None
		tokens = {"access_token": "renewed-elsewhere", "refresh_token": "refresh-2", "expires_in": 300}
		keep_sign_in_tokens(tokens, "provider", ISSUER, SESSION_END)
		return True

	acquire.side_effect = wait


def kept(idp) -> dict:
	[stored] = idp.redis.values()
	return json.loads(stored.removeprefix("encrypted:"))


def test_the_sign_in_token_is_exchanged_once_for_each_audience(idp):
	sign_in()
	assert get_token_on_behalf("peer") == get_token_on_behalf("peer") == "exchanged"
	assert idp.requests == [
		{
			"grant_type": TOKEN_EXCHANGE,
			"subject_token": "sign-in",
			"subject_token_type": on_behalf.ACCESS_TOKEN_TYPE,
			"requested_token_type": on_behalf.ACCESS_TOKEN_TYPE,
			"scope": "peer",
			"client_id": "sign-in",
			"client_secret": "s",
		}
	]


def test_entra_id_is_asked_on_behalf_of_for_the_audiences_default_scope(idp, mock_frappe, mocker):
	mocker.patch.object(on_behalf, "get_idp_type", return_value="Entra ID")
	mock_frappe.conf["sso_on_behalf_scope"] = "api://calling/Frappe.Call"
	sign_in()
	get_token_on_behalf("api://peer")
	[exchange] = idp.requests
	assert (exchange["grant_type"], exchange["assertion"], exchange["requested_token_use"]) == (
		JWT_BEARER,
		"sign-in",
		"on_behalf_of",
	)
	assert exchange["scope"] == "api://peer/.default"


def test_nothing_is_kept_with_on_behalf_calls_off(idp, mock_frappe):
	mock_frappe.conf["sso_on_behalf_calls"] = 0
	sign_in()
	assert idp.redis == {}


def test_the_tokens_are_kept_under_a_digest_of_the_session_and_only_for_its_person(idp, mock_frappe):
	sign_in()
	[key] = idp.redis
	assert "sid-1" not in key
	held = json.loads(idp.redis[key].removeprefix("encrypted:"))
	assert (held["user"], held["access_token"], held["refresh_token"]) == (
		"person@example.org",
		"sign-in",
		"refresh",
	)
	assert held["session_end"] > time.time()

	mock_frappe.session.user = "person@example.org"
	mock_frappe.session.sid = "person@example.org"
	with pytest.raises(SignInRequiredError):
		get_token_on_behalf("peer")
	mock_frappe.session.sid = "sid-1"
	mock_frappe.session.user = "Administrator"
	with pytest.raises(SignInRequiredError):
		get_token_on_behalf("peer")
	assert idp.requests == []


def test_a_token_about_to_expire_is_renewed_before_the_exchange(idp):
	sign_in(expires_in=on_behalf.EXPIRY_MARGIN_SECONDS)
	get_token_on_behalf("peer")
	assert idp.grants() == ["refresh_token", TOKEN_EXCHANGE]
	assert idp.requests[0]["refresh_token"] == "refresh"
	assert idp.requests[1]["subject_token"] == "renewed-1"


def test_a_renewal_another_request_made_while_this_one_waited_is_used_not_made_again(idp, mock_frappe):
	sign_in(expires_in=on_behalf.EXPIRY_MARGIN_SECONDS)
	renewed_while_waiting(mock_frappe)
	get_token_on_behalf("peer")
	assert idp.grants() == [TOKEN_EXCHANGE]
	assert idp.requests[0]["subject_token"] == "renewed-elsewhere"


def test_an_exchanged_token_is_kept_without_undoing_a_renewal_made_meanwhile(idp, mock_frappe):
	sign_in()
	renewed_while_waiting(mock_frappe)
	get_token_on_behalf("peer")
	assert (kept(idp)["access_token"], kept(idp)["refresh_token"]) == ("renewed-elsewhere", "refresh-2")
	assert kept(idp)["exchanged"]["peer"]["token"] == "exchanged"


def test_a_session_whose_tokens_stay_locked_is_a_token_request_error(idp, mock_frappe):
	sign_in(expires_in=0)
	mock_frappe.cache.lock.return_value.acquire.return_value = False
	with pytest.raises(TokenRequestError):
		get_token_on_behalf("peer")
	assert idp.requests == []
	assert idp.redis


@pytest.mark.parametrize("refresh_token", ["refresh", None])
def test_a_refused_renewal_forgets_the_tokens_and_asks_for_a_new_sign_in(idp, refresh_token):
	sign_in(expires_in=0, refresh_token=refresh_token)
	idp.refusals["refresh_token"] = ["invalid_grant"]
	with pytest.raises(SignInRequiredError):
		get_token_on_behalf("peer")
	assert idp.redis == {}


def test_a_revoked_token_is_renewed_once_and_exchanged_again(idp):
	sign_in()
	idp.refusals[TOKEN_EXCHANGE] = ["invalid_request"]
	assert get_token_on_behalf("peer") == "exchanged"
	assert idp.grants() == [TOKEN_EXCHANGE, "refresh_token", TOKEN_EXCHANGE]


@pytest.mark.parametrize("error", sorted(on_behalf.NEEDS_THE_PERSON))
def test_a_refusal_only_the_person_can_lift_is_not_retried(idp, error):
	sign_in()
	idp.refusals[TOKEN_EXCHANGE] = [error]
	with pytest.raises(SignInRequiredError, match=error):
		get_token_on_behalf("peer")
	assert idp.grants() == [TOKEN_EXCHANGE]
	assert idp.redis == {}


def test_a_sign_in_required_error_names_no_one(idp):
	with pytest.raises(SignInRequiredError) as before_sign_in:
		get_token_on_behalf("peer")
	sign_in()
	idp.refusals[TOKEN_EXCHANGE] = ["login_required"]
	with pytest.raises(SignInRequiredError) as refused:
		get_token_on_behalf("peer")
	for error in (before_sign_in.value, refused.value):
		assert "person@example.org" not in str(error)


@pytest.mark.parametrize("errors", [[None], ["unauthorized_client", "unauthorized_client"]])
def test_any_other_failure_is_a_token_request_error_and_keeps_the_sign_in(idp, errors):
	sign_in()
	idp.refusals[TOKEN_EXCHANGE] = list(errors)
	with pytest.raises(TokenRequestError):
		get_token_on_behalf("peer")
	assert idp.redis
	assert get_token_on_behalf("peer") == "exchanged"
