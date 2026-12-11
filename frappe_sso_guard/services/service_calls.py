# Copyright (c) 2026, International Committee of the Red Cross and contributors
# For license information, please see license.txt

"""Calls from this instance to another Frappe instance, as this instance's own service or as a person.

The other instance accepts a service's token through its SSO Service Account mapping, and a person's
through the binding that person's sign-in made there, in guard/service_accounts.py. Idempotency,
queueing and what to do while the other instance is down are left to the callers.
"""

from typing import Any

import frappe
import jwt
import requests

from frappe_sso_guard.services.idp import (
	ENTRA_ID,
	SSONotConfiguredError,
	TokenRequestError,
	get_idp_type,
	get_openid_configuration,
	get_provider_key,
	request_client_credentials_token,
)
from frappe_sso_guard.services.user_matching import get_bound_users, get_user_immutable_id

TOKEN_CACHE_PREFIX = "sso_service_token"
# A token is renewed this long before it expires, so that it cannot expire between the cache and the
# other instance, nor fall foul of a clock that runs ahead there.
EXPIRY_MARGIN_SECONDS = 60
CALL_TIMEOUT_SECONDS = 30
ENTRA_SCOPE_SUFFIX = "/.default"


def get_service_token(audience: str) -> str:
	"""An access token for this instance's service, for the instance known by this audience.

	The audience is what the other instance has as `sso_service_token_audience`. The token comes from
	the pinned issuer's token endpoint, by the client credentials grant, and is cached for this site
	until shortly before it expires.
	"""
	if not audience:
		raise SSONotConfiguredError("A service token needs the audience of the instance it is for")

	issuer, client_id, client_secret = _get_service_identity()
	cache_key = get_token_cache_key(issuer, client_id, audience)
	# From Redis, which drops the token when it expires: the request's or job's own copy of a cached value
	# never expires, so a long job would go on sending a token the identity provider no longer honours.
	if token := frappe.cache.get_value(cache_key, expires=True, use_local_cache=False):
		return token

	token, lifetime = _request_token(issuer, client_id, client_secret, audience)
	if lifetime > EXPIRY_MARGIN_SECONDS:
		frappe.cache.set_value(cache_key, token, expires_in_sec=lifetime - EXPIRY_MARGIN_SECONDS)
	return token


def call_instance(
	method: str,
	url: str,
	audience: str,
	*,
	params: dict[str, Any] | None = None,
	json: Any = None,
	data: dict[str, Any] | str | bytes | None = None,
	headers: dict[str, str] | None = None,
	timeout: float = CALL_TIMEOUT_SECONDS,
) -> requests.Response:
	"""Sends a request to another instance with this instance's service token.

	If the other instance answers 401, the token is replaced and the request sent once more: the
	identity provider may have revoked it or rotated its keys before it expired. A second 401 is
	returned as it is. The request is sent twice in that case, so data must not be a stream.
	"""
	request = {"params": params, "json": json, "data": data, "headers": headers, "timeout": timeout}
	response = _send(method, url, get_service_token(audience), **request)
	if response.status_code == 401:
		issuer, client_id, _client_secret = _get_service_identity()
		frappe.cache.delete_value(get_token_cache_key(issuer, client_id, audience))
		response = _send(method, url, get_service_token(audience), **request)
	return response


class UserNotConnectedError(Exception):
	"""The person holds no token for the Connected App that can be sent: they never connected, Frappe could
	not refresh the token, or it was issued for someone else. Each time, they connect again, in a browser."""


def call_instance_as_user(
	method: str,
	url: str,
	connected_app: str,
	*,
	user: str | None = None,
	params: dict[str, Any] | None = None,
	json: Any = None,
	data: dict[str, Any] | str | bytes | None = None,
	headers: dict[str, str] | None = None,
	timeout: float = CALL_TIMEOUT_SECONDS,
) -> requests.Response:
	"""Sends a request to another instance with a person's own token, so that it runs there as that person.

	The token comes from the Frappe Connected App this instance holds for the other one: the person
	connects to it once, and Frappe keeps the token in Token Cache and refreshes it once expired. The
	other instance accepts it when its sso_user_token_clients names the Connected App's client.

	- user is the signed-in person by default. Nothing here checks a permission: never take it from a
	  request.
	- A refresh commits the database transaction, as Frappe saves Token Cache with a commit, and waits on
	  the identity provider with no timeout. Call this outside a transaction that may have to roll back,
	  such as a document's validate.
	- A 401 is returned as it is, since Frappe offers no way to refresh a token before its expiry.
	"""
	user = user or frappe.session.user
	app = frappe.get_doc("Connected App", connected_app)
	# First: Frappe would try to refresh a connection never finished, and fail on it each time.
	held = app.get_token_cache(user)
	if not (held and held.get_password("access_token", raise_exception=False)):
		raise UserNotConnectedError(f"{user} has not connected to {connected_app}")
	token_cache = app.get_active_token(user)
	access_token = token_cache and token_cache.get_password("access_token", raise_exception=False)
	if not access_token:
		raise UserNotConnectedError(
			f"{user}'s token for {connected_app} could not be refreshed: see Error Log"
		)
	# Frappe keeps whatever token the identity provider issued for its session in the browser, whoever's.
	if _get_token_owner(access_token) != user:
		raise UserNotConnectedError(f"The token {connected_app} holds for {user} was issued for someone else")
	return _send(
		method, url, access_token, params=params, json=json, data=data, headers=headers, timeout=timeout
	)


def _get_token_owner(access_token: str) -> str | None:
	"""The account bound here to the identity the token was issued for, found as the other instance does."""
	try:
		# Read, not trusted: the token came from the identity provider's token endpoint to this server, and
		# the other instance verifies it.
		claims = jwt.decode(access_token, options={"verify_signature": False})
		identifier = get_user_immutable_id(claims, get_idp_type())
	except (jwt.PyJWTError, ValueError):
		return None
	bound_users = get_bound_users(get_provider_key(), identifier)
	return bound_users[0] if len(bound_users) == 1 else None


def _send(
	method: str, url: str, token: str, *, headers: dict[str, str] | None, **request: Any
) -> requests.Response:
	# The token replaces any Authorization header the caller gave.
	return requests.request(
		method, url, headers={**(headers or {}), "Authorization": f"Bearer {token}"}, **request
	)


def _get_service_identity() -> tuple[str, str, str]:
	# From the site config, where ICRC's vault writes the rotated secret. A System Manager cannot change it.
	conf = frappe.conf or {}
	issuer = conf.get("sso_issuer")
	if not issuer:
		raise SSONotConfiguredError("sso_issuer is not set in site_config.json")
	client_id = conf.get("sso_service_client_id")
	client_secret = conf.get("sso_service_client_secret")
	if not (client_id and client_secret):
		raise SSONotConfiguredError("sso_service_client_id and its secret are not in site_config.json")
	return issuer, client_id, client_secret


def get_token_cache_key(issuer: str, client_id: str, audience: str) -> str:
	"""Where this site keeps its token for an audience. frappe.cache prefixes every key with the site.

	The issuer and client are part of it, so a token from a former configuration is never handed out.
	"""
	return f"{TOKEN_CACHE_PREFIX}:{issuer}:{client_id}:{audience}"


def _request_token(issuer: str, client_id: str, client_secret: str, audience: str) -> tuple[str, int]:
	if get_idp_type() == ENTRA_ID:
		# Entra ID issues a token for an application's permissions as a whole, named by its .default scope.
		scope = audience if audience.endswith(ENTRA_SCOPE_SUFFIX) else f"{audience}{ENTRA_SCOPE_SUFFIX}"
	else:
		# Keycloak puts the audience in a token through a client scope; one named after it is requested.
		scope = audience

	try:
		token_endpoint = get_openid_configuration(issuer)["token_endpoint"]
	except requests.RequestException as e:
		raise TokenRequestError(f"The identity provider could not be reached: {type(e).__name__}") from None
	except ValueError:
		# A document naming another issuer, or lacking an endpoint: no token may be asked of it.
		raise TokenRequestError("The identity provider's discovery document is not usable") from None
	return request_client_credentials_token(token_endpoint, client_id, client_secret, scope)
