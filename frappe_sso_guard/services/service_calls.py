# Copyright (c) 2026, International Committee of the Red Cross and contributors
# For license information, please see license.txt

"""Calls from this instance to another Frappe instance, as this instance's own service or on behalf of the
person signed in here.

The other instance accepts a service's token through its SSO Service Account mapping, and a person's
through the binding that person's sign-in made there, in guard/service_accounts.py. Idempotency,
queueing and what to do while the other instance is down are left to the callers.
"""

from functools import partial
from typing import Any

import frappe
import requests

from frappe_sso_guard.services.idp import (
	SSONotConfiguredError,
	get_audience_scope,
	get_idp_type,
	get_token_endpoint,
	request_client_credentials_token,
)
from frappe_sso_guard.services.on_behalf import forget_token_on_behalf, get_token_on_behalf

TOKEN_CACHE_PREFIX = "sso_service_token"
# A token is renewed this long before it expires, so that it cannot expire between the cache and the
# other instance, nor fall foul of a clock that runs ahead there.
EXPIRY_MARGIN_SECONDS = 60
CALL_TIMEOUT_SECONDS = 30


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
	send = partial(_send, method, url, params=params, json=json, data=data, headers=headers, timeout=timeout)
	response = send(get_service_token(audience))
	if response.status_code == 401:
		issuer, client_id, _client_secret = _get_service_identity()
		frappe.cache.delete_value(get_token_cache_key(issuer, client_id, audience))
		response = send(get_service_token(audience))
	return response


def call_instance_on_behalf(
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
	"""Sends a request to another instance on behalf of the person signed in to this session, so that it
	runs there as them, with their rights.

	The token is exchanged for the person's own from their sign-in here (services/on_behalf.py). It raises
	SignInRequiredError when no token can be had for them until they sign in again, as in a background job:
	work done outside the person's session calls with call_instance, as the service. A 401 is retried once
	with a newly exchanged token, as call_instance does.
	"""
	send = partial(_send, method, url, params=params, json=json, data=data, headers=headers, timeout=timeout)
	response = send(get_token_on_behalf(audience))
	if response.status_code == 401:
		forget_token_on_behalf(audience)
		response = send(get_token_on_behalf(audience))
	return response


def _send(
	method: str,
	url: str,
	token: str,
	*,
	params: dict[str, Any] | None,
	json: Any,
	data: dict[str, Any] | str | bytes | None,
	headers: dict[str, str] | None,
	timeout: float,
) -> requests.Response:
	# The token replaces any Authorization header the caller gave.
	authorized = {**(headers or {}), "Authorization": f"Bearer {token}"}
	return requests.request(
		method, url, params=params, json=json, data=data, headers=authorized, timeout=timeout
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
	scope = get_audience_scope(audience, get_idp_type())
	return request_client_credentials_token(get_token_endpoint(issuer), client_id, client_secret, scope)
