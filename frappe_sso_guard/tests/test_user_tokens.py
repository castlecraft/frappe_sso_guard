# Copyright (c) 2026, International Committee of the Red Cross and contributors
# For license information, please see license.txt

import hashlib
import json
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch
from uuid import uuid4

import frappe
import requests
from cryptography.fernet import Fernet
from frappe.tests import IntegrationTestCase
from frappe.utils import set_request
from frappe.utils.password import encrypt

from frappe_sso_guard.guard import service_accounts
from frappe_sso_guard.services import on_behalf, service_calls
from frappe_sso_guard.services.audit import get_audit_logger
from frappe_sso_guard.services.idp import SSONotConfiguredError, TokenRequestError
from frappe_sso_guard.services.on_behalf import (
	JWT_BEARER,
	TOKEN_EXCHANGE,
	SignInRequiredError,
	forget_sign_in_tokens,
	forget_token_on_behalf,
	get_token_on_behalf,
	keep_sign_in_tokens,
)
from frappe_sso_guard.services.service_calls import call_instance_on_behalf
from frappe_sso_guard.tests.utils import (
	PEER_URL,
	SERVICE_AUDIENCE,
	SERVICE_ISSUER,
	WHOAMI,
	ServiceAccountSite,
	SignedTokenSite,
	delete_user,
	refusal_reasons,
)

PROVIDER = "test_sso_user_tokens"
# This instance's own sign-in, whose client makes the exchange.
SIGN_IN_KEY = "test_sso_on_behalf"
SIGN_IN_SECRET = "synthetic-sign-in-secret"
TOKEN_ENDPOINT = SERVICE_ISSUER + "/protocol/openid-connect/token"
GET_LIST = "/api/method/frappe.client.get_list?doctype=SSO%20Service%20Account"
CANNOT_BE_USED = "The bound account cannot be used by a call from another instance"


class PersonSite(SignedTokenSite):
	"""A SignedTokenSite that also holds a person, bound by their sign-in, and a client allowed to send their
	tokens."""

	def setUp(self):
		super().setUp()
		self.person_client = f"people-{uuid4()}"
		self.person_id = str(uuid4())
		# The site's own Social Login Key, where it has one, comes before sso_provider_key.
		self.provider = frappe.db.get_single_value("SSO Identity Settings", "social_login_key") or PROVIDER
		self.set_config(sso_provider_key=PROVIDER, sso_user_token_clients=[self.person_client])
		self.person = frappe.get_doc(
			{
				"doctype": "User",
				"email": f"person-{self.person_id}@example.org",
				"first_name": "Person",
				"user_type": "Website User",
				"send_welcome_email": 0,
				"social_logins": [{"provider": self.provider, "userid": self.person_id}],
			}
		).insert()
		# nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit -- reviewed: the requests run on their own thread and connection, which see committed records only.
		frappe.db.commit()
		self.addCleanup(self._remove_person)

	def _remove_person(self):
		frappe.db.rollback()
		frappe.db.delete("SSO Identity Assignment Log", {"user": self.person.name})
		# nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit -- reviewed: removes the records setUp committed, before the user, whose deletion may be retried.
		frappe.db.commit()
		delete_user(self.person.name)

	def person_token(self, **overrides) -> str:
		return self.sign(
			self.keycloak_claims(**{"azp": self.person_client, "sub": self.person_id, **overrides})
		)

	def bind_another_account(self, user: str, identifier: str):
		"""Binds one more account to an identifier, as only an edit by hand could."""
		binding = frappe.get_doc(
			{
				"doctype": "User Social Login",
				"parent": user,
				"parenttype": "User",
				"parentfield": "social_logins",
				"provider": self.provider,
				"userid": identifier,
			}
		)
		binding.db_insert()
		# nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit -- reviewed: the requests run on their own thread and connection, which see committed records only.
		frappe.db.commit()
		self.addCleanup(self._unbind, binding.name)

	def _unbind(self, binding: str):
		frappe.db.delete("User Social Login", binding)
		# nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit -- reviewed: removes the binding bind_another_account committed.
		frappe.db.commit()

	def bind_entra_identity(self) -> str:
		"""Rebinds the person as an Entra ID sign-in would, by oid and tid; returns the tenant."""
		tenant = str(uuid4())
		frappe.db.set_value(
			"User Social Login", {"parent": self.person.name}, "userid", f"{self.person_id}:{tenant}"
		)
		# nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit -- reviewed: the requests run on their own thread and connection, which see committed records only.
		frappe.db.commit()
		self.use_idp_type("Entra ID")
		return tenant

	def entra_person_token(self, tenant: str, drop: tuple[str, ...] = (), **overrides) -> str:
		"""An Entra ID v2.0 token issued to the client for the person: scp, and a sub of the client's own."""
		claims = {
			"azp": self.person_client,
			"oid": self.person_id,
			"tid": tenant,
			"sub": str(uuid4()),
			"scp": "Frappe.Call",
			**overrides,
		}
		return self.sign(self.entra_claims(drop=drop, **claims))

	def refused(self, token: str) -> list[str]:
		"""Sends the token, which must be refused; returns the reasons the guard logged."""
		with self.assertLogs(get_audit_logger(), "WARNING") as logs:
			self.assertEqual(self.get(token).status_code, 401)
		return refusal_reasons(logs, "User Token Refused")


class TestUserTokens(PersonSite, IntegrationTestCase):
	"""The called side: a person's token, from a client the site config names, runs the request as them."""

	def test_the_request_runs_as_the_person_with_their_own_rights(self):
		token = self.person_token()
		reply = self.get(token)
		self.assertEqual(reply.status_code, 200)
		self.assertEqual(reply.json["message"], self.person.name)
		self.assertEqual(self.get(token, GET_LIST).status_code, 403)

	def test_only_a_client_the_site_config_names_may_send_one(self):
		self.assertEqual(self.get(self.person_token(azp=f"other-{uuid4()}")).status_code, 401)
		self.assertEqual(self.get(self.person_token(azp=self.person_client.upper())).status_code, 401)
		self.set_config(sso_user_token_clients=[])
		self.assertEqual(self.get(self.person_token()).status_code, 401)
		# Any other value than a list or one client names none: the request is refused, not failed.
		for value in (True, 5, {"client": self.person_client}):
			with self.subTest(value=value):
				self.set_config(sso_user_token_clients=value)
				self.assertEqual(self.get(self.person_token()).status_code, 401)
		# Set without --parse, the value is one client.
		self.set_config(sso_user_token_clients=self.person_client)
		self.assertEqual(self.get(self.person_token()).status_code, 200)

	def test_a_person_without_an_account_bound_here_is_refused_and_none_is_made(self):
		stranger = str(uuid4())
		self.assertEqual(
			self.refused(self.person_token(sub=stranger)), ["No account here is bound to this person"]
		)
		self.assertFalse(frappe.db.exists("User Social Login", {"userid": stranger}))
		self.assertEqual(self.get(self.person_token(sub=self.person_id.upper())).status_code, 401)
		with patch.object(service_accounts, "get_provider_key", return_value=None):
			self.assertEqual(self.refused(self.person_token()), ["No account here is bound to this person"])

	def test_only_an_access_token_is_accepted(self):
		for token_type in ("ID", "Refresh"):
			with self.subTest(token_type=token_type):
				self.assertEqual(
					self.refused(self.person_token(typ=token_type)), ["Not a token issued for a person"]
				)

	def test_a_disabled_or_administrative_account_is_refused(self):
		token = self.person_token()
		frappe.db.set_value("User", self.person.name, "enabled", 0)
		# nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit -- reviewed: the request runs on its own thread and connection, which see committed changes only.
		frappe.db.commit()
		self.assertEqual(self.refused(token), [CANNOT_BE_USED])

		frappe.db.set_value("User", self.person.name, "enabled", 1)
		self.person.reload()
		self.person.add_roles("System Manager")
		# nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit -- reviewed: the request runs on its own thread and connection, which see committed changes only.
		frappe.db.commit()
		self.assertEqual(self.refused(token), [CANNOT_BE_USED])

	def test_a_standard_or_break_glass_account_is_refused(self):
		self.set_config(sso_break_glass_user=self.person.name)
		self.assertEqual(self.refused(self.person_token()), [CANNOT_BE_USED])
		self.set_config(sso_break_glass_user=None)

		administrator_id = str(uuid4())
		self.bind_another_account("Administrator", administrator_id)
		self.assertEqual(self.refused(self.person_token(sub=administrator_id)), [CANNOT_BE_USED])

	def test_the_persons_ip_restriction_applies(self):
		self.person.restrict_ip = "192.0.2.15"
		self.person.save()
		# nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit -- reviewed: the request runs on its own thread and connection, which see committed changes only.
		frappe.db.commit()
		# Frappe checks the IP restriction again after the auth hooks: the reason shows the guard did first.
		self.assertEqual(
			self.refused(self.person_token()), ["The bound account may not sign in from this IP address"]
		)

	def test_a_request_already_signed_in_as_another_user_is_refused(self):
		# Called here, in the test's own thread, which is signed in as Administrator.
		self.addCleanup(setattr, frappe.local, "request", getattr(frappe.local, "request", None))
		set_request(method="GET", path=WHOAMI, headers={"Authorization": f"Bearer {self.person_token()}"})
		with (
			self.assertLogs(get_audit_logger(), "WARNING") as logs,
			self.assertRaises(frappe.AuthenticationError),
		):
			service_accounts.authenticate()
		self.assertEqual(
			refusal_reasons(logs, "User Token Refused"), ["The request is already signed in as another user"]
		)

	def test_accepted_and_refused_tokens_are_logged_for_the_soc_not_kept(self):
		stranger = str(uuid4())
		with self.assertLogs(get_audit_logger(), "INFO") as logs:
			self.assertEqual(self.get(self.person_token()).status_code, 200)
			self.assertEqual(self.get(self.person_token(sub=stranger)).status_code, 401)
			self.person.add_roles("System Manager")
			# nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit -- reviewed: the request runs on its own thread and connection, which see committed changes only.
			frappe.db.commit()
			self.assertEqual(self.get(self.person_token()).status_code, 401)
		events = [json.loads(record.getMessage()) for record in logs.records]
		accepted, unbound, administrative = [
			event for event in events if event["event_type"].startswith("User Token")
		]

		self.assertEqual(accepted["event_type"], "User Token Accepted")
		self.assertEqual((accepted["user"], accepted["idp_identifier"]), (self.person.name, self.person_id))
		self.assertEqual(accepted["details"]["client_id"], self.person_client)
		# A refusal says whose token it was, as far as the guard got.
		for refused, user, identifier in (
			(unbound, None, stranger),
			(administrative, self.person.name, self.person_id),
		):
			self.assertEqual(refused["event_type"], "User Token Refused")
			self.assertEqual((refused["user"], refused["idp_identifier"]), (user, identifier))
			self.assertEqual(refused["details"]["client_id"], self.person_client)
		self.assertFalse(
			frappe.db.exists("SSO Identity Assignment Log", {"event_type": ("like", "User Token%")})
		)

	def test_an_entra_id_token_issued_for_the_person(self):
		tenant = self.bind_entra_identity()
		reply = self.get(self.entra_person_token(tenant))
		self.assertEqual(reply.status_code, 200)
		self.assertEqual(reply.json["message"], self.person.name)
		self.assertEqual(self.get(self.entra_person_token(str(uuid4()))).status_code, 401)
		self.assertEqual(
			self.refused(self.entra_person_token(tenant, idtyp="app")), ["Not a token issued for a person"]
		)
		self.assertEqual(
			self.refused(self.entra_person_token(tenant, ver="1.0")), ["Not a token issued for a person"]
		)
		self.assertEqual(
			self.refused(self.entra_person_token(tenant, drop=("oid",))),
			["The token does not name the person"],
		)
		# Without scp, the token was issued to the application for itself, and no service account maps it.
		app_only = self.entra_claims(azp=self.person_client, oid=self.person_id, tid=tenant)
		self.assertEqual(self.refused(self.sign(app_only)), ["Not a token issued for a person"])


class TestUserAndServiceTokens(PersonSite, ServiceAccountSite, IntegrationTestCase):
	"""A client named in sso_user_token_clients that also has a service account, and a person's identifier
	bound to that account too."""

	def test_a_service_account_mapping_comes_before_the_person(self):
		"""One client may send its service's token and people's: the mapping's subject tells them apart."""
		self.set_config(sso_user_token_clients=[self.client_id])
		self.assertEqual(self.get(self.sign(self.keycloak_claims())).json["message"], self.email)
		self.assertEqual(self.get(self.person_token(azp=self.client_id)).json["message"], self.person.name)

	def test_the_services_token_is_never_taken_for_a_persons(self):
		self.set_config(sso_user_token_clients=[self.client_id])
		frappe.db.set_value("SSO Service Account", self.mapping.name, "enabled", 0)
		# nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit -- reviewed: the request runs on its own thread and connection, which see committed changes only.
		frappe.db.commit()
		with self.assertLogs(get_audit_logger(), "WARNING") as logs:
			self.assertEqual(self.get(self.sign(self.keycloak_claims())).status_code, 401)
		self.assertEqual(
			refusal_reasons(logs, "Service Token Refused"), ["No enabled service account maps this client"]
		)
		self.assertEqual(refusal_reasons(logs, "User Token Refused"), [])

	def test_an_identifier_bound_to_two_accounts_is_refused(self):
		self.bind_another_account(self.user.name, self.person_id)
		self.assertEqual(
			self.refused(self.person_token()), ["More than one account here is bound to this person"]
		)


def _reply(status_code: int, body: dict) -> MagicMock:
	response = MagicMock(status_code=status_code)
	response.json.return_value = body
	return response


class TokenEndpoint:
	"""The identity provider's token endpoint as calls on a person's behalf use it: it renews the token
	from sign-in and exchanges it, or refuses each grant with the errors it is given, in turn."""

	def __init__(self, exchanged_token):
		self.exchanged_token = exchanged_token
		self.requests: list[dict] = []
		self.refusals: dict[str, list[str]] = {}
		self.reachable = True

	def post(self, url, data=None, timeout=None):
		self.requests.append(dict(data))
		if not self.reachable:
			raise requests.ConnectionError(f"{url} {data}")
		if errors := self.refusals.get(data["grant_type"]):
			return _reply(400, {"error": errors.pop(0), "error_description": f"refused {data}"})
		if data["grant_type"] == "refresh_token":
			renewed = sum(request["grant_type"] == "refresh_token" for request in self.requests)
			return _reply(200, {"access_token": f"renewed-{renewed}", "expires_in": 300})
		return _reply(200, {"access_token": self.exchanged_token(), "expires_in": 300})

	def grants(self) -> list[str]:
		return [request["grant_type"] for request in self.requests]


class OnBehalfSite(PersonSite):
	"""A PersonSite where calls on the person's behalf are on, with this instance's sign-in client and
	the identity provider's token endpoint, which issues a token the person's account here accepts."""

	def setUp(self):
		super().setUp()
		self.set_config(
			sso_on_behalf_calls=1,
			# Where Frappe looks for a provider's client before its Social Login Key.
			**{f"{SIGN_IN_KEY}_login": {"client_id": self.person_client, "client_secret": SIGN_IN_SECRET}},
		)
		# Made once: tokens signed in different seconds differ.
		self.exchanged = self.person_token()
		self.idp = TokenEndpoint(lambda: self.exchanged)
		self.enterContext(
			patch(
				"frappe_sso_guard.services.idp.get_openid_configuration",
				return_value={"token_endpoint": TOKEN_ENDPOINT},
			)
		)
		self.enterContext(patch.object(requests, "post", side_effect=self.idp.post))
		self.sid = frappe.generate_hash()

	@contextmanager
	def in_session(self, user: str | None = None, sid: str | None = None):
		"""This thread as a session, by default the one the person's sign-in opened."""
		# nosemgrep: frappe-semgrep-rules.rules.security.frappe-setuser -- reviewed: the test acts as the person's session, then as Administrator again.
		frappe.set_user(user or self.person.name)
		frappe.local.session.sid = sid or self.sid
		try:
			yield
		finally:
			# nosemgrep: frappe-semgrep-rules.rules.security.frappe-setuser -- reviewed: back to the Administrator the test's records are made as.
			frappe.set_user("Administrator")

	def sign_in(self, expires_in: int = 300, refresh_token: str | None = "sign-in-refresh"):
		"""Keeps what the callback keeps when sign-in opens the person's session."""
		tokens = {"access_token": "sign-in-access", "refresh_token": refresh_token, "expires_in": expires_in}
		session_end = (datetime.now(tz=UTC) + timedelta(hours=1)).isoformat()
		with self.in_session():
			keep_sign_in_tokens(tokens, SIGN_IN_KEY, SERVICE_ISSUER, session_end)
		self.addCleanup(self._sign_out)

	def _sign_out(self):
		with self.in_session():
			forget_sign_in_tokens()

	def token_on_behalf(self, audience: str = SERVICE_AUDIENCE) -> str:
		with self.in_session():
			return get_token_on_behalf(audience)


class TestCallsOnBehalf(OnBehalfSite, IntegrationTestCase):
	"""The calling side: the person's token from sign-in, exchanged for one for the other instance."""

	def test_the_sign_in_token_is_exchanged_by_this_instances_client_and_kept(self):
		self.sign_in()
		self.assertEqual(self.token_on_behalf(), self.token_on_behalf())
		[exchange] = self.idp.requests
		self.assertEqual(
			exchange,
			{
				"grant_type": TOKEN_EXCHANGE,
				"subject_token": "sign-in-access",
				"subject_token_type": on_behalf.ACCESS_TOKEN_TYPE,
				"requested_token_type": on_behalf.ACCESS_TOKEN_TYPE,
				"scope": SERVICE_AUDIENCE,
				"client_id": self.person_client,
				"client_secret": SIGN_IN_SECRET,
			},
		)

	def test_only_the_session_sign_in_opened_and_its_person_find_the_tokens(self):
		self.sign_in()
		for user, sid in (
			(self.person.name, frappe.generate_hash()),
			("Administrator", self.sid),
			# A background job's session ID is the user's name.
			(self.person.name, self.person.name),
		):
			with self.subTest(user=user, sid=sid), self.in_session(user, sid):
				with self.assertRaises(SignInRequiredError):
					get_token_on_behalf(SERVICE_AUDIENCE)
		self.assertEqual(self.idp.requests, [])

	def test_nothing_is_kept_unless_on_behalf_calls_are_on_and_it_goes_at_logout(self):
		self.set_config(sso_on_behalf_calls=0)
		self.sign_in()
		with self.assertRaises(SignInRequiredError):
			self.token_on_behalf()

		self.set_config(sso_on_behalf_calls=1)
		self.sign_in()
		self.assertIn(
			"frappe_sso_guard.guard.session_guard.forget_on_behalf_tokens", frappe.get_hooks("on_logout")
		)
		self._sign_out()
		with self.assertRaises(SignInRequiredError):
			self.token_on_behalf()

	def test_the_tokens_are_kept_encrypted_in_redis_and_expire_with_the_session(self):
		self.sign_in()
		self.token_on_behalf()
		key = f"{on_behalf.CACHE_PREFIX}:{hashlib.sha256(self.sid.encode()).hexdigest()}"
		stored = frappe.cache.get_value(key, expires=True, use_local_cache=False)
		for secret in ("sign-in-access", "sign-in-refresh", self.exchanged, self.sid):
			self.assertNotIn(secret, stored)
		self.assertLessEqual(frappe.cache.ttl(frappe.cache.make_key(key)), 3600)

	def test_tokens_kept_under_another_encryption_key_are_not_found_and_show_no_message(self):
		self.sign_in()
		key = f"{on_behalf.CACHE_PREFIX}:{hashlib.sha256(self.sid.encode()).hexdigest()}"
		frappe.cache.set_value(key, encrypt("{}", Fernet.generate_key().decode()), expires_in_sec=60)
		frappe.local.message_log = []
		with self.assertRaises(SignInRequiredError):
			self.token_on_behalf()
		self.assertEqual(frappe.local.message_log, [])

	def test_a_sign_in_token_about_to_expire_is_renewed_before_the_exchange(self):
		self.sign_in(expires_in=on_behalf.EXPIRY_MARGIN_SECONDS)
		self.token_on_behalf()
		renewal, exchange = self.idp.requests
		self.assertEqual(
			renewal,
			{
				"grant_type": "refresh_token",
				"refresh_token": "sign-in-refresh",
				"client_id": self.person_client,
				"client_secret": SIGN_IN_SECRET,
			},
		)
		self.assertEqual(exchange["subject_token"], "renewed-1")

		# The renewal returned no refresh token: the one from sign-in is kept for the next.
		with self.in_session():
			forget_token_on_behalf(SERVICE_AUDIENCE)
		self.idp.refusals[TOKEN_EXCHANGE] = ["invalid_request"]
		self.token_on_behalf()
		self.assertEqual(self.idp.requests[-2]["refresh_token"], "sign-in-refresh")

	def test_a_refused_renewal_asks_the_person_to_sign_in_again_and_forgets_their_tokens(self):
		for refresh_token in ("sign-in-refresh", None):
			with self.subTest(refresh_token=refresh_token):
				self.idp.requests.clear()
				self.sign_in(expires_in=0, refresh_token=refresh_token)
				self.idp.refusals["refresh_token"] = ["invalid_grant"]
				with self.assertRaises(SignInRequiredError):
					self.token_on_behalf()
				with self.assertRaises(SignInRequiredError):
					self.token_on_behalf()
				self.assertEqual(self.idp.grants(), ["refresh_token"] if refresh_token else [])

	def test_a_token_revoked_before_its_expiry_is_renewed_once_and_exchanged_again(self):
		self.sign_in()
		# As Keycloak answers once the person's session there has ended, before the token expires.
		self.idp.refusals[TOKEN_EXCHANGE] = ["invalid_request"]
		self.assertEqual(self.token_on_behalf(), self.exchanged)
		self.assertEqual(self.idp.grants(), [TOKEN_EXCHANGE, "refresh_token", TOKEN_EXCHANGE])
		self.assertEqual(self.idp.requests[-1]["subject_token"], "renewed-1")

	def test_a_refusal_only_the_person_can_lift_is_not_retried(self):
		for error in ("interaction_required", "consent_required"):
			with self.subTest(error=error):
				self.idp.requests.clear()
				self.sign_in()
				self.idp.refusals[TOKEN_EXCHANGE] = [error]
				with self.assertRaises(SignInRequiredError) as refused:
					self.token_on_behalf()
				self.assertIn(error, str(refused.exception))
				self.assertEqual(self.idp.grants(), [TOKEN_EXCHANGE])

	def test_a_refusal_the_person_cannot_lift_is_a_token_request_error_and_keeps_their_sign_in(self):
		self.sign_in()
		self.idp.refusals[TOKEN_EXCHANGE] = ["unauthorized_client", "unauthorized_client"]
		with self.assertRaises(TokenRequestError) as refused:
			self.token_on_behalf()
		self.assertEqual(refused.exception.error, "unauthorized_client")
		self.assertNotIn(SIGN_IN_SECRET, str(refused.exception))
		self.assertEqual(self.token_on_behalf(), self.exchanged)

	def test_an_identity_provider_that_cannot_be_reached_is_a_token_request_error(self):
		self.sign_in()
		self.idp.reachable = False
		with self.assertRaises(TokenRequestError) as refused:
			self.token_on_behalf()
		self.assertIsNone(refused.exception.error)
		self.assertNotIn(SIGN_IN_SECRET, str(refused.exception))
		self.assertEqual(self.idp.grants(), [TOKEN_EXCHANGE])
		self.idp.reachable = True
		self.assertEqual(self.token_on_behalf(), self.exchanged)

	def test_entra_id_is_asked_on_behalf_of_and_renews_the_token_for_this_instances_api(self):
		self.assertEqual(on_behalf.get_sign_in_scope(), "")
		self.use_idp_type("Entra ID")
		with self.assertRaises(SSONotConfiguredError):
			on_behalf.get_sign_in_scope()
		self.set_config(sso_on_behalf_scope="api://calling-instance/Frappe.Call")
		self.assertEqual(on_behalf.get_sign_in_scope(), "offline_access api://calling-instance/Frappe.Call")

		self.sign_in(expires_in=0)
		self.token_on_behalf("api://peer-instance")
		renewal, exchange = self.idp.requests
		self.assertEqual(renewal["scope"], "offline_access api://calling-instance/Frappe.Call")
		self.assertEqual(
			{name: exchange[name] for name in ("grant_type", "assertion", "requested_token_use", "scope")},
			{
				"grant_type": JWT_BEARER,
				"assertion": "renewed-1",
				"requested_token_use": "on_behalf_of",
				"scope": "api://peer-instance/.default",
			},
		)


class TestCallsOnBehalfThroughThisSite(OnBehalfSite, IntegrationTestCase):
	"""Both sides: this site calls itself on the person's behalf, and its guard runs the call as them."""

	def setUp(self):
		super().setUp()
		self.enterContext(patch.object(service_calls.requests, "request", side_effect=self.through_this_site))

	def call(self):
		with self.in_session():
			return call_instance_on_behalf("GET", PEER_URL + WHOAMI, SERVICE_AUDIENCE)

	def test_the_call_runs_on_the_other_instance_as_the_person(self):
		self.sign_in()
		reply = self.call()
		self.assertEqual(reply.status_code, 200)
		self.assertEqual(reply.json()["message"], self.person.name)

	def test_a_refused_call_is_sent_once_more_with_a_newly_exchanged_token(self):
		tokens = iter([self.person_token(aud="another-instance"), self.person_token()])
		self.idp.exchanged_token = lambda: next(tokens)
		self.sign_in()
		reply = self.call()
		self.assertEqual(reply.status_code, 200)
		self.assertEqual((self.calls, self.idp.grants()), (2, [TOKEN_EXCHANGE, TOKEN_EXCHANGE]))

	def test_a_person_with_no_account_bound_on_the_other_instance_is_refused(self):
		self.idp.exchanged_token = lambda: self.person_token(sub=str(uuid4()))
		self.sign_in()
		self.assertEqual(self.call().status_code, 401)
