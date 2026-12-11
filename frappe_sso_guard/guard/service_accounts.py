# Copyright (c) 2026, International Committee of the Red Cross and contributors
# For license information, please see license.txt

from typing import NamedTuple

import frappe
import jwt
import requests
from frappe.auth import validate_ip_address

from frappe_sso_guard.guard.session_guard import holds_admin_role, is_break_glass_user
from frappe_sso_guard.services.audit import log_audit_event
from frappe_sso_guard.services.idp import (
	CLOCK_SKEW_SECONDS,
	ENTRA_ID,
	REQUIRED_CLAIMS,
	SIGNING_ALGORITHMS,
	get_idp_type,
	get_jwk_client,
	get_openid_configuration,
	get_provider_key,
)
from frappe_sso_guard.services.user_matching import get_bound_users, get_user_immutable_id

# A v1.0 token names its client in appid, not azp, and has another issuer than the pinned v2.0 one,
# so a v1.0 token never reaches the checks below.
ENTRA_ACCESS_TOKEN_VERSION = "2.0"


class _Caller(NamedTuple):
	"""Who a verified token lets the request run as."""

	user: str
	client_id: str
	# The service's sub, or the person's identifier as their sign-in bound it: sub, or oid:tid on Entra ID.
	identifier: str
	for_person: bool


def get_user_token_clients() -> list[str]:
	"""sso_user_token_clients: the clients whose tokens issued for a person this site accepts as that person.

	In the site config, as the break-glass account is: a client named there acts here as anyone it holds a
	token for, so naming one takes shell access, which a System Manager does not have.
	"""
	clients = frappe.conf.get("sso_user_token_clients") or []
	# Set without --parse, the value is one client.
	if isinstance(clients, str):
		return [clients]
	# Any other value names no client, so that a mistake in it turns the feature off, not every request into
	# an error.
	return [client for client in clients if isinstance(client, str)] if isinstance(clients, list) else []


def eligible_user(user: str) -> bool:
	return bool(
		user
		and user not in frappe.STANDARD_USERS
		and not is_break_glass_user(user)
		and frappe.db.get_value("User", {"name": user, "enabled": 1}, "name") == user
		and not holds_admin_role(user)
	)


def _is_service_token(claims: dict, idp_type: str) -> bool:
	"""Whether a verified access token was issued to an application for itself, not for a person."""
	if idp_type == ENTRA_ID:
		# Entra ID marks no access token with typ. scp, the delegated scopes, is only in a token issued for a
		# person, and idtyp says the same where the app registration emits it.
		return (
			claims["ver"] == ENTRA_ACCESS_TOKEN_VERSION
			and "scp" not in claims
			and claims.get("idtyp", "app") == "app"
		)
	return claims["typ"] == "Bearer"


def _is_person_token(claims: dict, idp_type: str) -> bool:
	"""Whether a verified access token was issued to an application for a person who signed in there."""
	if idp_type == ENTRA_ID:
		# idtyp is user in a token issued for a person, where the app registration emits that optional claim.
		return (
			claims["ver"] == ENTRA_ACCESS_TOKEN_VERSION
			and "scp" in claims
			and claims.get("idtyp", "user") == "user"
		)
	# Keycloak types a service's token and a person's alike: whose sub it carries tells them apart.
	return _is_service_token(claims, idp_type)


class _TokenRefused(Exception):
	"""A token naming this site's issuer that a check refused. The message is the reason the audit log gives,
	and the rest what the token was known to stand for when it was refused."""

	def __init__(
		self,
		reason: str,
		*,
		for_person: bool = False,
		client_id: str | None = None,
		identifier: str | None = None,
		user: str | None = None,
	):
		super().__init__(reason)
		self.for_person = for_person
		self.client_id = client_id
		self.identifier = identifier
		self.user = user


def authenticate():
	"""Authenticate an incoming Keycloak or Entra ID token for this API request: a service's, as the
	user SSO Service Account maps it to, or a person's from a client sso_user_token_clients names, as
	that person."""
	issuer = frappe.conf.get("sso_issuer")
	audience = frappe.conf.get("sso_service_token_audience")
	if not issuer or not audience:
		return
	header = frappe.get_request_header("Authorization", "").split()
	if len(header) != 2 or header[0].lower() != "bearer" or not frappe.request.path.startswith("/api/"):
		return
	token = header[1]
	try:
		# Route by issuer only. Discovery always uses the issuer pinned by the site operator.
		hint = jwt.decode(token, options={"verify_signature": False})
	except jwt.PyJWTError:
		return
	if hint.get("iss") != issuer:
		return

	# Logged, never kept in the table: a refused token authenticates nobody, and an accepted one comes with each call.
	try:
		caller = _verify(token, issuer, audience)
	except _TokenRefused as refusal:
		log_audit_event(
			event_type="User Token Refused" if refusal.for_person else "Service Token Refused",
			status="Refused",
			user=refusal.user,
			idp_identifier=refusal.identifier,
			details={"reason": str(refusal), "client_id": refusal.client_id, "path": frappe.request.path},
			persist=False,
		)
		raise frappe.AuthenticationError from None
	log_audit_event(
		event_type="User Token Accepted" if caller.for_person else "Service Token Accepted",
		status="Success",
		user=caller.user,
		idp_identifier=caller.identifier,
		details={"client_id": caller.client_id, "path": frappe.request.path},
		persist=False,
	)
	if frappe.session.user == caller.user:
		return
	# set_user resets form_dict; API method arguments must survive authentication.
	form_dict = frappe.local.form_dict
	# nosemgrep: frappe-semgrep-rules.rules.security.frappe-setuser -- reviewed: the user this verified token maps to, a service account's or the account bound to the person an allowed client sent it for, checked as eligible in _verify.
	frappe.set_user(caller.user)
	frappe.local.form_dict = form_dict


def _verify(token: str, issuer: str, audience: str) -> _Caller:
	"""Who the token lets the request run as, or _TokenRefused."""
	idp_type = get_idp_type()
	marker = "ver" if idp_type == ENTRA_ID else "typ"
	try:
		discovery = get_openid_configuration(issuer)
		key = get_jwk_client(discovery["jwks_uri"]).get_signing_key_from_jwt(token)
		claims = jwt.decode(
			token,
			key.key,
			algorithms=SIGNING_ALGORITHMS,
			issuer=issuer,
			audience=audience,
			leeway=CLOCK_SKEW_SECONDS,
			options={"require": [*REQUIRED_CLAIMS, "azp", marker]},
		)
	except (jwt.PyJWTError, requests.RequestException, ValueError, TypeError, OverflowError) as error:
		# The class only, such as InvalidAudienceError: a message could carry text from the token.
		raise _TokenRefused(type(error).__name__) from None

	if not isinstance(claims["azp"], str) or not isinstance(claims["sub"], str):
		raise _TokenRefused("Not a service token")
	caller = _get_service_caller(claims, issuer, idp_type) or _get_person_caller(claims, idp_type)
	if not caller:
		if _is_service_token(claims, idp_type):
			raise _TokenRefused("No enabled service account maps this client", client_id=claims["azp"])
		raise _TokenRefused("Not a service token", client_id=claims["azp"])

	if frappe.session.user not in ("", "Guest", caller.user):
		raise _TokenRefused("The request is already signed in as another user", **caller._asdict())
	try:
		validate_ip_address(caller.user)
	except frappe.AuthenticationError:
		reason = (
			"The bound account may not sign in from this IP address"
			if caller.for_person
			else "The mapped user may not sign in from this IP address"
		)
		raise _TokenRefused(reason, **caller._asdict()) from None
	return caller


def _get_service_caller(claims: dict, issuer: str, idp_type: str) -> _Caller | None:
	"""The service account this token's client and subject map to, or None if it is no service's token."""
	if not _is_service_token(claims, idp_type):
		return None
	mapping = frappe.db.get_value(
		"SSO Service Account",
		{"client_id": claims["azp"]},
		["client_id", "subject", "issuer", "user", "enabled"],
		as_dict=True,
	)
	# Identity claims are case-sensitive, including on databases with a case-insensitive collation.
	if not mapping or (mapping.issuer, mapping.client_id, mapping.subject) != (
		issuer,
		claims["azp"],
		claims["sub"],
	):
		return None
	caller = _Caller(mapping.user, mapping.client_id, mapping.subject, for_person=False)
	# A disabled mapping still says whose token it is: the service's, which is refused, never a person's.
	if not mapping.enabled:
		raise _TokenRefused("No enabled service account maps this client", **caller._asdict())
	if not eligible_user(mapping.user):
		raise _TokenRefused("The mapped user cannot sign in with a service token", **caller._asdict())
	return caller


def _get_person_caller(claims: dict, idp_type: str) -> _Caller | None:
	"""The account the person's own sign-in here bound to the identity this token was issued for, or None if
	its client may not send a person's token.

	Never created: a person without an account here, or one whose account is not bound yet, is refused.
	"""
	client_id = claims["azp"]
	if client_id not in get_user_token_clients():
		return None
	if not _is_person_token(claims, idp_type):
		raise _TokenRefused("Not a token issued for a person", for_person=True, client_id=client_id)
	try:
		identifier = get_user_immutable_id(claims, idp_type)
	except ValueError:
		raise _TokenRefused(
			"The token does not name the person", for_person=True, client_id=client_id
		) from None

	bound_users = get_bound_users(get_provider_key(), identifier)
	if len(bound_users) != 1:
		reason = (
			"More than one account here is bound to this person"
			if bound_users
			else "No account here is bound to this person"
		)
		raise _TokenRefused(reason, for_person=True, client_id=client_id, identifier=identifier)
	caller = _Caller(bound_users[0], client_id, identifier, for_person=True)
	# As for a service account: what another instance holds a token for never acts as an administrator.
	if not eligible_user(caller.user):
		raise _TokenRefused(
			"The bound account cannot be used by a call from another instance", **caller._asdict()
		)
	return caller
