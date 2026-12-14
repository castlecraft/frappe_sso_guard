# Copyright (c) 2026, International Committee of the Red Cross and contributors
# For license information, please see license.txt

import contextvars
import os
import time
import unittest
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from threading import Thread
from unittest.mock import patch

import frappe
import jwt
import requests
from frappe.tests import IntegrationTestCase
from frappe.utils import get_url

from frappe_sso_guard import commands
from frappe_sso_guard.guard.service_accounts import get_user_token_clients
from frappe_sso_guard.services import on_behalf, service_calls
from frappe_sso_guard.services.idp import CLOCK_SKEW_SECONDS, get_provider_key
from frappe_sso_guard.services.on_behalf import (
	TOKEN_EXCHANGE,
	SignInRequiredError,
	forget_sign_in_tokens,
	get_token_on_behalf,
	keep_sign_in_tokens,
)
from frappe_sso_guard.services.service_calls import call_instance, call_instance_on_behalf, get_service_token
from frappe_sso_guard.tests.utils import WHOAMI, delete_user, remove_traces_of_deleted

KEYCLOAK_URL = os.environ.get("KEYCLOAK_URL", commands.KEYCLOAK_DEFAULT_URL).rstrip("/")
PEER_SITE = os.environ.get("SSO_PEER_SITE")
PEER_URL = (os.environ.get("SSO_PEER_URL") or "").rstrip("/")
REALM = "frappe-sso-guard-peer"
ISSUER = f"{KEYCLOAK_URL}/realms/{REALM}"
PEER_AUDIENCE = "frappe-peer-instance"
OTHER_AUDIENCE = "frappe-other-instance"
CALLER = "frappe-calling-instance"
PEER_USER = "test.peer.caller@example.org"
# The calling instance's sign-in client, which exchanges a person's token, and the peer's binding of people.
SIGN_IN_CLIENT = "frappe-calling-instance-people"
SIGN_IN_PROVIDER = "frappe-sso-guard-caller"
PEER_PROVIDER = "frappe-sso-guard-peer"
PERSON = "peer.person"
STRANGER = "peer.stranger"


def _email(username: str) -> str:
	return f"test.{username}@example.org"


def _on_peer(function, *args):
	"""Runs a function on the peer site's own database, on a thread of its own, and commits."""
	sites_path = frappe.local.sites_path
	outcome = {}

	def run():
		try:
			frappe.init(PEER_SITE, sites_path=sites_path)
			frappe.connect()
			# nosemgrep: frappe-semgrep-rules.rules.security.frappe-setuser -- reviewed: records on the peer are made as Administrator, as a System Manager would.
			frappe.set_user("Administrator")
			outcome["value"] = function(*args)
			# nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit -- reviewed: the peer's own server reads its database, so what is made there is committed.
			frappe.db.commit()
		except BaseException as e:
			outcome["error"] = e
		finally:
			frappe.destroy()

	# An empty context: frappe.local lives in context variables, which Python can hand down to a thread.
	thread = Thread(target=contextvars.Context().run, args=(run,))
	thread.start()
	thread.join()
	if "error" in outcome:
		raise outcome["error"]
	return outcome.get("value")


def _read_peer_config() -> tuple[str | None, str | None, str | None, str | None, list[str]]:
	return (
		frappe.conf.get("sso_issuer"),
		frappe.conf.get("sso_service_token_audience"),
		frappe.db.get_single_value("SSO Identity Settings", "idp_type", cache=False),
		get_provider_key(),
		get_user_token_clients(),
	)


def _bind_person_on_peer(subject: str) -> None:
	"""The person's account on the peer, as their own sign-in there would have bound it. The stranger has
	none."""
	_remove_people()
	frappe.get_doc(
		{
			"doctype": "User",
			"email": _email(PERSON),
			"first_name": "Peer person",
			"user_type": "Website User",
			"send_welcome_email": 0,
			"social_logins": [{"provider": PEER_PROVIDER, "userid": subject}],
		}
	).insert()


def _remove_people() -> None:
	people = tuple(_email(username) for username in (PERSON, STRANGER))
	frappe.db.delete("SSO Identity Assignment Log", {"user": ("in", people)})
	# nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit -- reviewed: removes what the test committed, before the users, whose deletion may be retried.
	frappe.db.commit()
	for person in people:
		delete_user(person)


def _map_caller_on_peer(subject: str) -> None:
	_remove_caller_from_peer()
	frappe.get_doc(
		{
			"doctype": "User",
			"email": PEER_USER,
			"first_name": "Calling instance",
			"user_type": "Website User",
			"send_welcome_email": 0,
		}
	).insert()
	frappe.get_doc(
		{
			"doctype": "SSO Service Account",
			"client_id": CALLER,
			"subject": subject,
			"user": PEER_USER,
			"enabled": 1,
		}
	).insert()


def _remove_caller_from_peer() -> None:
	mappings = tuple(frappe.get_all("SSO Service Account", filters={"client_id": CALLER}, pluck="name"))
	for mapping in mappings:
		frappe.delete_doc("SSO Service Account", mapping, delete_permanently=True)
	remove_traces_of_deleted("SSO Service Account", mappings)
	frappe.db.delete("SSO Identity Assignment Log", {"user": PEER_USER})
	# nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit -- reviewed: removes what the test committed on the peer, before the user, whose deletion may be retried.
	frappe.db.commit()
	if frappe.db.exists("User", PEER_USER):
		delete_user(PEER_USER)


class KeycloakRealm:
	"""A realm with one calling instance's client, and an optional client scope per audience it asks for."""

	def __init__(self, admin_password: str):
		self.admin_password = admin_password

	def _call(self, method, path="", **kwargs):
		token = commands.get_keycloak_admin_token(KEYCLOAK_URL, self.admin_password)
		response = requests.request(
			method,
			f"{KEYCLOAK_URL}/admin/realms{path}",
			headers={"Authorization": f"Bearer {token}"},
			timeout=commands.KEYCLOAK_TIMEOUT_SECONDS,
			**kwargs,
		)
		response.raise_for_status()
		return response

	def create(self) -> tuple[str, str]:
		"""Returns the calling client's secret and its service account's subject."""
		self.delete()
		self._call("POST", json={"realm": REALM, "enabled": True})
		self.scopes = {
			audience: self._create_audience_scope(audience) for audience in (PEER_AUDIENCE, OTHER_AUDIENCE)
		}
		scopes = list(self.scopes.values())
		secret = frappe.generate_hash(length=32)
		created = self._call(
			"POST",
			f"/{REALM}/clients",
			json={
				"clientId": CALLER,
				"secret": secret,
				"publicClient": False,
				"serviceAccountsEnabled": True,
				"standardFlowEnabled": False,
				"directAccessGrantsEnabled": False,
				"fullScopeAllowed": False,
			},
		)
		self.client_uuid = created.headers["Location"].rsplit("/", 1)[1]
		for scope in scopes:
			self._call("PUT", f"/{REALM}/clients/{self.client_uuid}/optional-client-scopes/{scope}")
		account = self._call("GET", f"/{REALM}/clients/{self.client_uuid}/service-account-user").json()
		return secret, account["id"]

	def _create_audience_scope(self, audience: str) -> str:
		created = self._call(
			"POST",
			f"/{REALM}/client-scopes",
			json={
				"name": audience,
				"protocol": "openid-connect",
				"attributes": {"include.in.token.scope": "true", "display.on.consent.screen": "false"},
				"protocolMappers": [
					{
						"name": f"{audience} audience",
						"protocol": "openid-connect",
						"protocolMapper": "oidc-audience-mapper",
						"config": {
							"included.custom.audience": audience,
							"access.token.claim": "true",
							"id.token.claim": "false",
						},
					}
				],
			},
		)
		return created.headers["Location"].rsplit("/", 1)[1]

	def create_sign_in(self) -> None:
		"""The calling instance's sign-in client, allowed to exchange the tokens it receives, and two people."""
		self.sign_in_secret = frappe.generate_hash(length=32)
		created = self._call(
			"POST",
			f"/{REALM}/clients",
			json={
				"clientId": SIGN_IN_CLIENT,
				"secret": self.sign_in_secret,
				"publicClient": False,
				"standardFlowEnabled": True,
				"redirectUris": [f"{get_url()}/*"],
				# The test signs a person in by password, which only this test realm allows.
				"directAccessGrantsEnabled": True,
				"fullScopeAllowed": False,
				"attributes": {"standard.token.exchange.enabled": "true"},
			},
		)
		self.sign_in_uuid = created.headers["Location"].rsplit("/", 1)[1]
		scope = self.scopes[PEER_AUDIENCE]
		self._call("PUT", f"/{REALM}/clients/{self.sign_in_uuid}/optional-client-scopes/{scope}")
		self.passwords, self.subjects = {}, {}
		for username in (PERSON, STRANGER):
			self.passwords[username] = frappe.generate_hash(length=24)
			created = self._call(
				"POST",
				f"/{REALM}/users",
				json={
					"username": username,
					"email": _email(username),
					"emailVerified": True,
					"enabled": True,
					"firstName": "Peer",
					"lastName": "Person",
					"credentials": [
						{"type": "password", "value": self.passwords[username], "temporary": False}
					],
				},
			)
			self.subjects[username] = created.headers["Location"].rsplit("/", 1)[1]

	def sign_in(self, username: str) -> dict:
		"""What the calling instance's sign-in receives for the person: here by password, there through
		their browser."""
		response = requests.post(
			f"{ISSUER}/protocol/openid-connect/token",
			data={
				"grant_type": "password",
				"client_id": SIGN_IN_CLIENT,
				"client_secret": self.sign_in_secret,
				"username": username,
				"password": self.passwords[username],
				"scope": "openid email profile",
			},
			timeout=commands.KEYCLOAK_TIMEOUT_SECONDS,
		)
		response.raise_for_status()
		return response.json()

	def end_session(self, username: str) -> None:
		"""Ends the person's sessions at Keycloak, as their logout elsewhere or an administrator would."""
		self._call("POST", f"/{REALM}/users/{self.subjects[username]}/logout")

	def set_token_lifespan(self, seconds: int | None, client_uuid: str | None = None) -> None:
		client_uuid = client_uuid or self.client_uuid
		client = self._call("GET", f"/{REALM}/clients/{client_uuid}").json()
		# Keycloak keeps an attribute an update leaves out; an empty one goes back to the realm's lifespan.
		client.setdefault("attributes", {})["access.token.lifespan"] = str(seconds or "")
		self._call("PUT", f"/{REALM}/clients/{client_uuid}", json=client)

	def delete(self) -> None:
		try:
			self._call("DELETE", f"/{REALM}")
		except requests.HTTPError as e:
			if e.response is None or e.response.status_code != 404:
				raise


class TestTwoInstances(IntegrationTestCase):
	"""This site calls another Frappe site over HTTP with a real Keycloak token.

	Runs when KEYCLOAK_PASSWORD, SSO_PEER_SITE and SSO_PEER_URL are set. The peer is another site on
	this bench, served at SSO_PEER_URL, whose site config pins this realm's issuer as sso_issuer and
	sso_service_token_audience as PEER_AUDIENCE. The calls made on a person's behalf also need
	sso_provider_key PEER_PROVIDER and SIGN_IN_CLIENT in sso_user_token_clients there, and skip without
	them. CI sets it all up in test.yml.
	"""

	@classmethod
	def setUpClass(cls):
		super().setUpClass()
		cls.admin_password = os.environ.get("KEYCLOAK_PASSWORD")
		if not (cls.admin_password and PEER_SITE and PEER_URL):
			raise unittest.SkipTest("KEYCLOAK_PASSWORD, SSO_PEER_SITE and SSO_PEER_URL are not all set")
		requests.get(f"{KEYCLOAK_URL}/realms/master", timeout=5).raise_for_status()
		requests.get(f"{PEER_URL}/api/method/ping", timeout=10).raise_for_status()

		issuer, audience, idp_type, provider, user_token_clients = _on_peer(_read_peer_config)
		if (issuer, audience) != (ISSUER, PEER_AUDIENCE) or (idp_type or "Keycloak") != "Keycloak":
			raise AssertionError(
				f"{PEER_SITE} must pin sso_issuer {ISSUER} and sso_service_token_audience {PEER_AUDIENCE}, "
				f"with Keycloak as its identity provider; it has {issuer}, {audience} and {idp_type}"
			)

		# Registered as each thing is made, so that a failure part way removes what was made before it.
		cls.realm = KeycloakRealm(cls.admin_password)
		cls.addClassCleanup(cls.realm.delete)
		cls.secret, cls.subject = cls.realm.create()
		cls.addClassCleanup(_on_peer, _remove_caller_from_peer)
		_on_peer(_map_caller_on_peer, cls.subject)
		cls.people = provider == PEER_PROVIDER and SIGN_IN_CLIENT in user_token_clients
		if cls.people:
			cls.realm.create_sign_in()
			cls.addClassCleanup(_on_peer, _remove_people)
			_on_peer(_bind_person_on_peer, cls.realm.subjects[PERSON])

	def setUp(self):
		self.enterContext(
			patch.dict(
				frappe.conf,
				{
					"sso_issuer": ISSUER,
					"sso_service_client_id": CALLER,
					"sso_service_client_secret": self.secret,
				},
			)
		)
		if self.people:
			sign_in_client = {"client_id": SIGN_IN_CLIENT, "client_secret": self.realm.sign_in_secret}
			self.enterContext(
				patch.dict(
					frappe.conf, {"sso_on_behalf_calls": 1, f"{SIGN_IN_PROVIDER}_login": sign_in_client}
				)
			)
		for module in (service_calls, on_behalf):
			self.enterContext(patch.object(module, "get_idp_type", return_value="Keycloak"))
		self.token_requests = self.enterContext(
			patch.object(service_calls.requests, "post", wraps=requests.post)
		)
		frappe.cache.delete_value(f"oidc_discovery_{ISSUER}")
		self._forget_tokens()
		self.addCleanup(self._forget_tokens)

	def _forget_tokens(self):
		for audience in (PEER_AUDIENCE, OTHER_AUDIENCE):
			frappe.cache.delete_value(service_calls.get_token_cache_key(ISSUER, CALLER, audience))

	def _ask_peer(self, token: str) -> requests.Response:
		return requests.get(PEER_URL + WHOAMI, headers={"Authorization": f"Bearer {token}"}, timeout=30)

	def test_one_instance_calls_another_as_its_mapped_user(self):
		for _call in range(2):
			reply = call_instance("GET", PEER_URL + WHOAMI, PEER_AUDIENCE)
			self.assertEqual(reply.status_code, 200, reply.text[:500])
			self.assertEqual(reply.json()["message"], PEER_USER)
		# Kept between calls.
		self.assertEqual(self.token_requests.call_count, 1)
		claims = jwt.decode(get_service_token(PEER_AUDIENCE), options={"verify_signature": False})
		self.assertEqual((claims["aud"], claims["azp"], claims["sub"]), (PEER_AUDIENCE, CALLER, self.subject))
		self.assertLessEqual(claims["exp"] - claims["iat"], 300)

	def test_a_token_for_another_audience_is_refused(self):
		token = get_service_token(OTHER_AUDIENCE)
		self.assertEqual(jwt.decode(token, options={"verify_signature": False})["aud"], OTHER_AUDIENCE)
		self.assertEqual(self._ask_peer(token).status_code, 401)
		self.assertEqual(call_instance("GET", PEER_URL + WHOAMI, OTHER_AUDIENCE).status_code, 401)

	def test_an_expired_token_is_refused_and_the_caller_takes_a_new_one(self):
		self.realm.set_token_lifespan(1)
		self.addCleanup(self.realm.set_token_lifespan, None)
		expired = get_service_token(PEER_AUDIENCE)
		expiry = jwt.decode(expired, options={"verify_signature": False})["exp"]
		# The called side allows for clock skew, so a token is refused only once that has passed too.
		time.sleep(max(0, expiry + CLOCK_SKEW_SECONDS + 2 - time.time()))
		self.assertEqual(self._ask_peer(expired).status_code, 401)

		frappe.cache.set_value(service_calls.get_token_cache_key(ISSUER, CALLER, PEER_AUDIENCE), expired)
		reply = call_instance("GET", PEER_URL + WHOAMI, PEER_AUDIENCE)
		self.assertEqual(reply.status_code, 200, reply.text[:500])
		self.assertEqual(reply.json()["message"], PEER_USER)

	# Calls on a person's behalf

	@contextmanager
	def _signed_in(self, username: str):
		"""This thread as the session the person's sign-in here opened, holding what that sign-in received."""
		if not self.people:
			self.skipTest(
				f"{PEER_SITE} has no sso_provider_key {PEER_PROVIDER} "
				f"or no {SIGN_IN_CLIENT} in sso_user_token_clients"
			)
		tokens = self.realm.sign_in(username)
		sid = frappe.generate_hash()
		# nosemgrep: frappe-semgrep-rules.rules.security.frappe-setuser -- reviewed: the test acts as the person's session, then as Administrator again.
		frappe.set_user(_email(username))
		frappe.local.session.sid = sid
		try:
			session_end = (datetime.now(tz=UTC) + timedelta(hours=1)).isoformat()
			keep_sign_in_tokens(tokens, SIGN_IN_PROVIDER, ISSUER, session_end)
			self.token_requests.reset_mock()
			yield
		finally:
			# nosemgrep: frappe-semgrep-rules.rules.security.frappe-setuser -- reviewed: back in the person's session to log it out, then Administrator again.
			frappe.set_user(_email(username))
			frappe.local.session.sid = sid
			forget_sign_in_tokens()
			# nosemgrep: frappe-semgrep-rules.rules.security.frappe-setuser -- reviewed: back to the Administrator the test's records are made as.
			frappe.set_user("Administrator")

	def _call_on_behalf(self) -> requests.Response:
		return call_instance_on_behalf("GET", PEER_URL + WHOAMI, PEER_AUDIENCE)

	def _grants(self) -> list[str]:
		"""What the calling instance's sign-in client asked of Keycloak, apart from the test's own requests."""
		requests_made = (call.kwargs["data"] for call in self.token_requests.call_args_list)
		return [data["grant_type"] for data in requests_made if data["client_id"] == SIGN_IN_CLIENT]

	def test_a_person_signed_in_here_calls_another_instance_as_themselves(self):
		with self._signed_in(PERSON):
			for _call in range(2):
				reply = self._call_on_behalf()
				self.assertEqual(reply.status_code, 200, reply.text[:500])
				self.assertEqual(reply.json()["message"], _email(PERSON))
			token = get_token_on_behalf(PEER_AUDIENCE)
		# Exchanged once, then kept for the session.
		self.assertEqual(self._grants(), [TOKEN_EXCHANGE])
		claims = jwt.decode(token, options={"verify_signature": False})
		self.assertIn(PEER_AUDIENCE, claims["aud"])
		self.assertEqual((claims["azp"], claims["sub"]), (SIGN_IN_CLIENT, self.realm.subjects[PERSON]))

	def test_a_person_with_no_account_bound_on_the_other_instance_is_refused(self):
		with self._signed_in(STRANGER):
			self.assertEqual(self._call_on_behalf().status_code, 401)

	def test_a_sign_in_token_about_to_expire_is_renewed_before_the_exchange(self):
		if self.people:
			# Shorter than the margin the calling instance leaves before a token expires.
			self.realm.set_token_lifespan(30, self.realm.sign_in_uuid)
			self.addCleanup(self.realm.set_token_lifespan, None, self.realm.sign_in_uuid)
		with self._signed_in(PERSON):
			reply = self._call_on_behalf()
		self.assertEqual(reply.status_code, 200, reply.text[:500])
		self.assertEqual(reply.json()["message"], _email(PERSON))
		self.assertEqual(self._grants(), ["refresh_token", TOKEN_EXCHANGE])

	def test_a_person_whose_session_at_keycloak_has_ended_must_sign_in_again(self):
		with self._signed_in(PERSON):
			self.realm.end_session(PERSON)
			with self.assertRaises(SignInRequiredError):
				self._call_on_behalf()
			# Their tokens are gone: Keycloak is not asked again.
			with self.assertRaises(SignInRequiredError):
				self._call_on_behalf()
		self.assertEqual(self._grants(), [TOKEN_EXCHANGE, "refresh_token"])

	def test_work_outside_the_persons_session_cannot_call_on_their_behalf(self):
		with self._signed_in(PERSON):
			# A background job the person queued runs with their name as its session ID.
			# nosemgrep: frappe-semgrep-rules.rules.security.frappe-setuser -- reviewed: as a background job runs; _signed_in restores the session.
			frappe.set_user(_email(PERSON))
			with self.assertRaises(SignInRequiredError):
				self._call_on_behalf()
		self.assertEqual(self._grants(), [])
