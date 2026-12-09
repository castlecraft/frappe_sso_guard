# Copyright (c) 2026, International Committee of the Red Cross and contributors
# For license information, please see license.txt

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
)

# A v1.0 token names its client in appid, not azp, and has another issuer than the pinned v2.0 one,
# so a v1.0 token never reaches the checks below.
ENTRA_ACCESS_TOKEN_VERSION = "2.0"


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


class _TokenRefused(Exception):
	"""A service token naming this site's issuer that a check refused. The message is the reason the audit log gives."""


def authenticate():
	"""Authenticate an incoming Keycloak or Entra ID service token for this API request."""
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
		claims, user = _verify(token, issuer, audience)
	except _TokenRefused as refusal:
		log_audit_event(
			event_type="Service Token Refused",
			status="Refused",
			details={"reason": str(refusal), "path": frappe.request.path},
			persist=False,
		)
		raise frappe.AuthenticationError from None
	log_audit_event(
		event_type="Service Token Accepted",
		status="Success",
		user=user,
		idp_identifier=claims["sub"],
		details={"client_id": claims["azp"], "path": frappe.request.path},
		persist=False,
	)
	if frappe.session.user == user:
		return
	# set_user resets form_dict; API method arguments must survive authentication.
	form_dict = frappe.local.form_dict
	# nosemgrep: frappe-semgrep-rules.rules.security.frappe-setuser -- reviewed: the user mapped to this verified token's issuer, client and subject, checked as eligible in _verify.
	frappe.set_user(user)
	frappe.local.form_dict = form_dict


def _verify(token: str, issuer: str, audience: str) -> tuple[dict, str]:
	"""The token's claims and the user it maps to, or _TokenRefused."""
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

	client_id = claims["azp"]
	if (
		not _is_service_token(claims, idp_type)
		or not isinstance(client_id, str)
		or not isinstance(claims["sub"], str)
	):
		raise _TokenRefused("Not a service token")
	mapping = frappe.db.get_value(
		"SSO Service Account",
		{"client_id": client_id, "enabled": 1},
		["client_id", "subject", "issuer", "user"],
		as_dict=True,
	)
	# Identity claims are case-sensitive, including on databases with a case-insensitive collation.
	if not mapping or (mapping.issuer, mapping.client_id, mapping.subject) != (
		issuer,
		client_id,
		claims["sub"],
	):
		raise _TokenRefused("No enabled service account maps this client")
	if not eligible_user(mapping.user):
		raise _TokenRefused("The mapped user cannot sign in with a service token")
	if frappe.session.user not in ("", "Guest", mapping.user):
		raise _TokenRefused("The request is already signed in as another user")
	try:
		validate_ip_address(mapping.user)
	except frappe.AuthenticationError:
		raise _TokenRefused("The mapped user may not sign in from this IP address") from None
	return claims, mapping.user
