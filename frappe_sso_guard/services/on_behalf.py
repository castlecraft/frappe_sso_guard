# Copyright (c) 2026, International Committee of the Red Cross and contributors
# For license information, please see license.txt

"""Tokens for calls another instance runs as the person signed in here: On-Behalf-Of on Entra ID, token
exchange on Keycloak.

The tokens the person's sign-in received are kept for that session only: in Redis, encrypted with the
site's key, removed at logout and expiring with the session, never in the database. This instance's
sign-in client exchanges them for a short-lived token for the other instance. Work done outside the
person's session, such as a background job, cannot act on their behalf: it calls as the service.
"""

import hashlib
import json
import time
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from datetime import datetime
from typing import Any

import frappe
from frappe.utils.oauth import get_oauth_keys
from frappe.utils.password import decrypt, encrypt
from redis.exceptions import LockNotOwnedError

from frappe_sso_guard.services.idp import (
	ENTRA_ID,
	HTTP_TIMEOUT_SECONDS,
	SSONotConfiguredError,
	TokenRequestError,
	get_audience_scope,
	get_idp_type,
	get_token_endpoint,
	get_token_lifetime,
	request_token,
)

CACHE_PREFIX = "sso_on_behalf"
# A token is replaced this long before it expires, as a service token is.
EXPIRY_MARGIN_SECONDS = 60
# Longer than a renewal's request to the identity provider may take.
LOCK_SECONDS = HTTP_TIMEOUT_SECONDS + 5
TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"
JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"
# Refusals only the person can lift, by signing in again, consenting or giving another factor.
NEEDS_THE_PERSON = frozenset({"interaction_required", "consent_required", "login_required"})
# Refused again after a refresh: the grant the person gave at sign-in is no longer good.
SIGN_IN_ERRORS = NEEDS_THE_PERSON | {"invalid_grant"}


class SignInRequiredError(Exception):
	"""No token can be had on the person's behalf until they sign in again through the identity provider.

	This context has no session the identity provider opened (a background job, the break-glass account,
	an API key), their session there has ended, or it asks for consent or another factor.
	"""


def is_enabled() -> bool:
	"""sso_on_behalf_calls in the site config: sign-in keeps the person's tokens for their session."""
	return bool(frappe.conf.get("sso_on_behalf_calls"))


def get_sign_in_scope() -> str:
	"""What sign-in asks for besides openid, email and profile, so that its token can be exchanged.

	Entra ID exchanges only an access token issued for this instance's own API, named by
	sso_on_behalf_scope, and renews it only with a refresh token. Keycloak issues its token to this
	instance's sign-in client, with a refresh token, already.
	"""
	if not is_enabled() or get_idp_type() != ENTRA_ID:
		return ""
	scope = frappe.conf.get("sso_on_behalf_scope")
	if not scope:
		raise SSONotConfiguredError("sso_on_behalf_calls needs sso_on_behalf_scope on Entra ID")
	return f"offline_access {scope}"


def keep_sign_in_tokens(tokens: dict[str, Any], provider: str, issuer: str, session_end: str) -> None:
	"""Keeps the tokens of the sign-in that has just opened this session, when on-behalf calls are on."""
	if not is_enabled() or not isinstance(tokens.get("access_token"), str):
		return
	held = {
		"user": frappe.session.user,
		"provider": provider,
		"issuer": issuer,
		"session_end": datetime.fromisoformat(session_end).timestamp(),
		"exchanged": {},
	}
	_hold_person_token(held, tokens, get_token_lifetime(tokens))
	_save(held)


def forget_sign_in_tokens() -> None:
	"""Removes the tokens kept for this session, which otherwise expire with it."""
	frappe.cache.delete_value(_cache_key())


def get_token_on_behalf(audience: str) -> str:
	"""A token for the instance known by this audience, issued for the person signed in to this session.

	Kept for the session until shortly before it expires. Raises SignInRequiredError when none can be had
	until the person signs in again, and TokenRequestError when the identity provider fails otherwise.
	"""
	held = _load()
	if not held:
		raise SignInRequiredError("No sign-in through the identity provider is open in this context")
	exchanged = held["exchanged"].get(audience)
	if exchanged and exchanged["expires_at"] > time.time():
		return exchanged["token"]

	token, lifetime = _exchange_for(held, audience)
	if lifetime > EXPIRY_MARGIN_SECONDS:
		with _session_lock():
			# Into what is kept now, which another request of the session may have renewed meanwhile.
			if current := _load():
				current["exchanged"][audience] = {
					"token": token,
					"expires_at": time.time() + lifetime - EXPIRY_MARGIN_SECONDS,
				}
				_save(current)
	return token


def forget_token_on_behalf(audience: str) -> None:
	"""Drops the token kept for this audience, so that the next call exchanges the person's token again."""
	with _session_lock():
		if held := _load():
			held["exchanged"].pop(audience, None)
			_save(held)


def _exchange_for(held: dict[str, Any], audience: str) -> tuple[str, int]:
	token_endpoint = get_token_endpoint(held["issuer"])
	client = get_oauth_keys(held["provider"])
	if held["expires_at"] - EXPIRY_MARGIN_SECONDS <= time.time():
		held = _renew(held, token_endpoint, client)
	try:
		return _exchange(held["access_token"], audience, token_endpoint, client)
	except TokenRequestError as refusal:
		if refusal.error is None:
			raise
		if refusal.error in NEEDS_THE_PERSON:
			raise _sign_in_again(refusal.error) from None

	# The person's token may have been revoked before it expired, as when their session at the identity
	# provider ended: Keycloak then refuses the exchange as invalid_request. A refresh tells.
	held = _renew(held, token_endpoint, client)
	try:
		return _exchange(held["access_token"], audience, token_endpoint, client)
	except TokenRequestError as refusal:
		if refusal.error in SIGN_IN_ERRORS:
			raise _sign_in_again(refusal.error) from None
		raise


def _exchange(
	subject_token: str, audience: str, token_endpoint: str, client: dict[str, str]
) -> tuple[str, int]:
	idp_type = get_idp_type()
	scope = get_audience_scope(audience, idp_type)
	if idp_type == ENTRA_ID:
		grant = {
			"grant_type": JWT_BEARER,
			"assertion": subject_token,
			"requested_token_use": "on_behalf_of",
			"scope": scope,
		}
	else:
		grant = {
			"grant_type": TOKEN_EXCHANGE,
			"subject_token": subject_token,
			"subject_token_type": ACCESS_TOKEN_TYPE,
			"requested_token_type": ACCESS_TOKEN_TYPE,
			"scope": scope,
		}
	body, lifetime = request_token(token_endpoint, {**grant, **client})
	return body["access_token"], lifetime


def _renew(held: dict[str, Any], token_endpoint: str, client: dict[str, str]) -> dict[str, Any]:
	"""The person's tokens, renewed by this request, or by another of the session while it waited."""
	with _session_lock():
		current = _load()
		if not current:
			raise _sign_in_again("no tokens are kept")
		if current["access_token"] != held["access_token"]:
			return current
		_refresh(current, token_endpoint, client)
		return current


def _refresh(held: dict[str, Any], token_endpoint: str, client: dict[str, str]) -> None:
	if not held.get("refresh_token"):
		raise _sign_in_again("no refresh token")
	grant = {"grant_type": "refresh_token", "refresh_token": held["refresh_token"]}
	if scope := get_sign_in_scope():
		grant["scope"] = scope
	try:
		body, lifetime = request_token(token_endpoint, {**grant, **client})
	except TokenRequestError as refusal:
		if refusal.error is None:
			raise
		# Their session at the identity provider has ended, or the grant was revoked.
		raise _sign_in_again(refusal.error) from None
	_hold_person_token(held, body, lifetime)
	_save(held)


def _sign_in_again(reason: str) -> SignInRequiredError:
	forget_sign_in_tokens()
	# Naming no one: a caller may log it, and the Error Log is no place for a person's address.
	return SignInRequiredError(f"The person must sign in again through the identity provider: {reason}")


def _hold_person_token(held: dict[str, Any], tokens: dict[str, Any], lifetime: int) -> None:
	held["access_token"] = tokens["access_token"]
	# A refresh need not return a new refresh token; the one held then stays good.
	held["refresh_token"] = tokens.get("refresh_token") or held.get("refresh_token")
	held["expires_at"] = time.time() + lifetime


def _cache_key() -> str:
	# The session ID is a credential: the key holds a digest of it.
	return f"{CACHE_PREFIX}:{hashlib.sha256(frappe.session.sid.encode()).hexdigest()}"


@contextmanager
def _session_lock() -> Iterator[None]:
	# One request of a session at a time renews or saves its tokens: Keycloak may revoke a refresh token once
	# used, so two renewals would sign the person out, and a request holding an older copy would save it over
	# a newer one.
	lock = frappe.cache.lock(
		frappe.cache.make_key(f"{_cache_key()}:lock"), timeout=LOCK_SECONDS, blocking_timeout=LOCK_SECONDS
	)
	if not lock.acquire():
		raise TokenRequestError("Another request of this session is still renewing the person's token")
	try:
		yield
	finally:
		# Held past LOCK_SECONDS, it has expired, and another request may hold it now.
		with suppress(LockNotOwnedError):
			lock.release()


def _load() -> dict[str, Any] | None:
	stored = frappe.cache.get_value(_cache_key(), expires=True, use_local_cache=False)
	if not stored:
		return None
	try:
		held = json.loads(decrypt(stored))
	except frappe.ValidationError:
		# Kept under another encryption key. Frappe's decrypt has queued a message about the site's key, which
		# the person would see although only their sign-in is lost.
		frappe.clear_last_message()
		return None
	# A background job's session ID is the user's name: only a session the sign-in opened finds its tokens,
	# and only for the person it opened it for.
	return held if held.get("user") == frappe.session.user else None


def _save(held: dict[str, Any]) -> None:
	seconds_left = int(held["session_end"] - time.time())
	if seconds_left <= 0:
		forget_sign_in_tokens()
		return
	frappe.cache.set_value(_cache_key(), encrypt(json.dumps(held)), expires_in_sec=seconds_left)
