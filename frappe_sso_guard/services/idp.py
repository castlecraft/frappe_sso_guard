# Copyright (c) 2026, International Committee of the Red Cross and contributors
# For license information, please see license.txt

import base64
import hashlib
import hmac
import re
from typing import Any

import frappe
import jwt
import requests
from jwt import PyJWKClient

DISCOVERY_PATH = "/.well-known/openid-configuration"
SIGNING_ALGORITHMS = ["RS256", "RS384", "RS512", "ES256", "ES384", "ES512"]
REQUIRED_CLAIMS = ["exp", "iat", "iss", "aud", "sub"]
CLOCK_SKEW_SECONDS = 60
HTTP_TIMEOUT_SECONDS = 10
JWKS_CACHE: dict[str, PyJWKClient] = {}
DEFAULT_SESSION_MAX_HOURS_LIMIT = 12
ENTRA_ID = "Entra ID"
ENTRA_SCOPE_SUFFIX = "/.default"
# RFC 6749 error codes are words of these characters.
OAUTH_ERROR_CODE = re.compile(r"[a-z_]{1,64}")


class SSONotConfiguredError(Exception):
	"""The site lacks a setting the sign-in cannot safely run without."""


def get_provider_key() -> str | None:
	"""The Social Login Key that bound Users are bound through."""
	conf = frappe.conf or {}
	return frappe.db.get_single_value("SSO Identity Settings", "social_login_key") or conf.get(
		"sso_provider_key"
	)


def get_idp_type() -> str:
	"""Keycloak, Entra ID or Generic OIDC: the claims each one puts in its tokens differ."""
	return frappe.db.get_single_value("SSO Identity Settings", "idp_type") or "Keycloak"


def get_session_max_hours_limit() -> int:
	"""The longest session the site allows. Only the server can raise it; a System Manager can shorten it."""
	conf = frappe.conf or {}
	return int(conf.get("sso_session_max_hours_limit") or DEFAULT_SESSION_MAX_HOURS_LIMIT)


def get_sso_config() -> dict[str, Any]:
	"""Retrieves SSO configuration from site_config and SSO Identity Settings."""
	conf = frappe.conf or {}
	force_sso = int(conf.get("force_sso", 1))
	sso_issuer = conf.get("sso_issuer")

	# Fetch single settings doc
	settings = frappe.get_single("SSO Identity Settings")
	social_login_key = settings.social_login_key or conf.get("sso_provider_key")
	limit = get_session_max_hours_limit()
	session_max_hours = min(int(settings.session_max_hours or limit), limit)
	idp_type = settings.idp_type or "Keycloak"

	return {
		"force_sso": force_sso,
		"sso_issuer": sso_issuer,
		"social_login_key": social_login_key,
		"session_max_hours": session_max_hours,
		"idp_type": idp_type,
		"enable_single_logout": bool(settings.enable_single_logout),
		"admin_notification_emails": settings.admin_notification_emails,
	}


def get_sign_in_config() -> dict[str, Any]:
	"""The SSO configuration, refusing a site without a pinned issuer or a Social Login Key.

	The issuer has no fallback to the Social Login Key: a System Manager can edit that record, and
	pointing it at another identity provider would let whoever runs that provider sign in as anyone.
	"""
	config = get_sso_config()
	if not config["sso_issuer"]:
		raise SSONotConfiguredError("sso_issuer is not set in site_config.json")
	if not config["social_login_key"]:
		raise SSONotConfiguredError("No Social Login Key is configured for single sign-on")
	return config


def get_openid_configuration(issuer_url: str) -> dict[str, Any]:
	"""Fetches the OpenID Connect discovery document from the pinned issuer."""
	cache_key = f"oidc_discovery_{issuer_url}"
	cached = frappe.cache.get_value(cache_key)
	if isinstance(cached, dict) and cached.get("issuer") == issuer_url and _has_discovery_endpoints(cached):
		return cached

	discovery_url = issuer_url.rstrip("/") + DISCOVERY_PATH
	resp = requests.get(discovery_url, timeout=HTTP_TIMEOUT_SECONDS)
	resp.raise_for_status()
	config = resp.json()
	if not isinstance(config, dict):
		raise ValueError("The discovery document must be a JSON object")
	if config.get("issuer") != issuer_url:
		raise ValueError("The discovery document names another issuer than the pinned one")
	if not _has_discovery_endpoints(config):
		raise ValueError("The discovery document lacks an endpoint the sign-in needs")

	frappe.cache.set_value(cache_key, config, expires_in_sec=86400)
	return config


def _has_discovery_endpoints(config: dict) -> bool:
	return all(
		isinstance(endpoint, str) and endpoint.strip()
		for endpoint in (
			config.get("authorization_endpoint"),
			config.get("token_endpoint"),
			config.get("jwks_uri"),
		)
	)


def get_jwk_client(jwks_uri: str) -> PyJWKClient:
	"""Returns a cached PyJWKClient instance for token signature verification."""
	if jwks_uri not in JWKS_CACHE:
		# Cache the expiring key set. Caching individual keys indefinitely would keep retired keys valid.
		JWKS_CACHE[jwks_uri] = PyJWKClient(jwks_uri, timeout=HTTP_TIMEOUT_SECONDS)
	return JWKS_CACHE[jwks_uri]


def make_code_challenge(code_verifier: str) -> str:
	"""The S256 PKCE challenge for a verifier."""
	digest = hashlib.sha256(code_verifier.encode()).digest()
	return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def exchange_code(
	token_endpoint: str,
	code: str,
	redirect_uri: str,
	client_id: str,
	client_secret: str,
	code_verifier: str,
) -> dict[str, Any]:
	"""Exchanges an authorization code for the identity provider's tokens."""
	resp = requests.post(
		token_endpoint,
		data={
			"grant_type": "authorization_code",
			"code": code,
			"redirect_uri": redirect_uri,
			"client_id": client_id,
			"client_secret": client_secret,
			"code_verifier": code_verifier,
		},
		timeout=HTTP_TIMEOUT_SECONDS,
	)
	resp.raise_for_status()
	return resp.json()


class TokenRequestError(Exception):
	"""The identity provider issued no access token. The message names the failure, never the credential.

	error is the OAuth error code of a refusal, such as invalid_grant, and None when the identity provider
	could not be reached or did not say why it refused.
	"""

	def __init__(self, message: str, error: str | None = None):
		super().__init__(message)
		self.error = error


def get_token_endpoint(issuer: str) -> str:
	"""The pinned issuer's token endpoint, from its discovery document."""
	try:
		return get_openid_configuration(issuer)["token_endpoint"]
	except requests.RequestException as e:
		raise TokenRequestError(f"The identity provider could not be reached: {type(e).__name__}") from None
	except ValueError:
		# A document naming another issuer, or lacking an endpoint: no token may be asked of it.
		raise TokenRequestError("The identity provider's discovery document is not usable") from None


def get_audience_scope(audience: str, idp_type: str) -> str:
	"""The scope that asks the identity provider for a token for another instance's audience."""
	if idp_type == ENTRA_ID:
		# Entra ID issues a token for an application's permissions as a whole, named by its .default scope.
		return audience if audience.endswith(ENTRA_SCOPE_SUFFIX) else f"{audience}{ENTRA_SCOPE_SUFFIX}"
	# Keycloak puts the audience in a token through a client scope; one named after it is requested.
	return audience


def request_token(token_endpoint: str, data: dict[str, str]) -> tuple[dict[str, Any], int]:
	"""Posts a request to a token endpoint. Returns the answer, which holds an access token, and the
	seconds that token lives, 0 when not given."""
	try:
		response = requests.post(token_endpoint, data=data, timeout=HTTP_TIMEOUT_SECONDS)
	except requests.RequestException as e:
		# Without the cause: its text can carry the request, and a logged traceback would print it.
		raise TokenRequestError(f"The identity provider could not be reached: {type(e).__name__}") from None

	try:
		body = response.json()
	except ValueError:
		body = None
	if response.status_code != 200:
		error = body.get("error") if isinstance(body, dict) else None
		# Only a code: the description is the identity provider's own text.
		error = error if isinstance(error, str) and OAUTH_ERROR_CODE.fullmatch(error) else None
		raise TokenRequestError(
			f"The identity provider refused the request: {response.status_code} {error or ''}".rstrip(), error
		)
	if body is None:
		raise TokenRequestError("The identity provider's answer is not JSON")

	token = body.get("access_token") if isinstance(body, dict) else None
	if not isinstance(token, str) or not token:
		raise TokenRequestError("The identity provider returned no access token")
	return body, get_token_lifetime(body)


def get_token_lifetime(body: dict[str, Any]) -> int:
	"""The seconds the access token of a token endpoint's answer lives, 0 when not given."""
	try:
		return int(body.get("expires_in") or 0)
	except TypeError, ValueError:
		return 0


def request_client_credentials_token(
	token_endpoint: str, client_id: str, client_secret: str, scope: str | None = None
) -> tuple[str, int]:
	"""An access token by the client credentials grant, and the seconds it lives, 0 when not given."""
	data = {"grant_type": "client_credentials", "client_id": client_id, "client_secret": client_secret}
	if scope:
		data["scope"] = scope
	body, lifetime = request_token(token_endpoint, data)
	return body["access_token"], lifetime


def verify_id_token(
	id_token: str,
	jwks_uri: str,
	expected_issuer: str,
	expected_audience: str,
	expected_nonce: str,
) -> dict[str, Any]:
	"""Verifies the ID token's signature, issuer, audience, expiry and nonce, or raises."""
	signing_key = get_jwk_client(jwks_uri).get_signing_key_from_jwt(id_token)

	claims = jwt.decode(
		id_token,
		signing_key.key,
		algorithms=SIGNING_ALGORITHMS,
		audience=expected_audience,
		issuer=expected_issuer,
		leeway=CLOCK_SKEW_SECONDS,
		options={"require": REQUIRED_CLAIMS},
	)

	if not hmac.compare_digest((claims.get("nonce") or "").encode(), expected_nonce.encode()):
		raise ValueError("ID token nonce mismatch")

	return claims
