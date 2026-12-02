# Copyright (c) 2026, International Committee of the Red Cross and contributors
# For license information, please see license.txt

"""Calls from this instance to another Frappe instance, authenticated as this instance's own service.

The other instance accepts the token through its SSO Service Account mapping, in
guard/service_accounts.py. Only the service's own identity is carried: calls made for a user,
idempotency, queueing and what to do while the other instance is down are left to their callers.
"""

from typing import Any

import frappe
import requests

from frappe_sso_guard.services.idp import (
	HTTP_TIMEOUT_SECONDS,
	SSONotConfiguredError,
	get_idp_type,
	get_openid_configuration,
)

TOKEN_CACHE_PREFIX = "sso_service_token"
# A token is renewed this long before it expires, so that it cannot expire between the cache and the
# other instance, nor fall foul of a clock that runs ahead there.
EXPIRY_MARGIN_SECONDS = 60
CALL_TIMEOUT_SECONDS = 30
ENTRA_SCOPE_SUFFIX = "/.default"


class ServiceTokenError(Exception):
	"""The identity provider issued no token for this instance's service, so no call can be made."""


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


def call_instance(method: str, url: str, audience: str, **kwargs: Any) -> requests.Response:
	"""Sends a request to another instance with this instance's service token, as requests.request does.

	If the other instance answers 401, the token is replaced and the request sent once more: the
	identity provider may have revoked it or rotated its keys before it expired. A second 401 is
	returned as it is. The request is sent twice in that case, so a body must be data or json, not a
	stream.
	"""
	kwargs.setdefault("timeout", CALL_TIMEOUT_SECONDS)
	response = _send(method, url, get_service_token(audience), kwargs)
	if response.status_code == 401:
		issuer, client_id, _client_secret = _get_service_identity()
		frappe.cache.delete_value(get_token_cache_key(issuer, client_id, audience))
		response = _send(method, url, get_service_token(audience), kwargs)
	return response


def _send(method: str, url: str, token: str, kwargs: dict[str, Any]) -> requests.Response:
	headers = {**(kwargs.get("headers") or {}), "Authorization": f"Bearer {token}"}
	return requests.request(method, url, **{**kwargs, "headers": headers})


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
	if get_idp_type() == "Entra ID":
		# Entra ID issues a token for an application's permissions as a whole, named by its .default scope.
		scope = audience if audience.endswith(ENTRA_SCOPE_SUFFIX) else f"{audience}{ENTRA_SCOPE_SUFFIX}"
	else:
		# Keycloak puts the audience in a token through a client scope; one named after it is requested.
		scope = audience

	try:
		response = requests.post(
			get_openid_configuration(issuer)["token_endpoint"],
			data={
				"grant_type": "client_credentials",
				"client_id": client_id,
				"client_secret": client_secret,
				"scope": scope,
			},
			timeout=HTTP_TIMEOUT_SECONDS,
		)
	except requests.RequestException as e:
		# Without the cause: its text can carry the request, and a logged traceback would print it.
		raise ServiceTokenError(f"The identity provider could not be reached: {type(e).__name__}") from None

	if response.status_code != 200:
		raise ServiceTokenError(f"The identity provider refused the credential: {response.status_code}")
	try:
		body = response.json()
	except ValueError:
		raise ServiceTokenError("The identity provider's answer is not JSON") from None

	token = body.get("access_token") if isinstance(body, dict) else None
	if not isinstance(token, str) or not token:
		raise ServiceTokenError("The identity provider returned no access token")
	try:
		lifetime = int(body.get("expires_in") or 0)
	except TypeError, ValueError:
		lifetime = 0
	return token, lifetime
