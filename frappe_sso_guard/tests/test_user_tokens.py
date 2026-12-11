# Copyright (c) 2026, International Committee of the Red Cross and contributors
# For license information, please see license.txt

import json
from unittest.mock import MagicMock, patch
from uuid import uuid4

import frappe
from frappe.integrations.doctype.connected_app.connected_app import ConnectedApp, OAuth2Session
from frappe.tests import IntegrationTestCase
from frappe.utils import set_request

from frappe_sso_guard.guard import service_accounts
from frappe_sso_guard.services import service_calls
from frappe_sso_guard.services.audit import get_audit_logger
from frappe_sso_guard.services.service_calls import UserNotConnectedError, call_instance_as_user
from frappe_sso_guard.tests.utils import (
	PEER_URL,
	SERVICE_ISSUER,
	WHOAMI,
	ServiceAccountSite,
	SignedTokenSite,
	delete_user,
	refusal_reasons,
	remove_connected_app,
)

PROVIDER = "test_sso_user_tokens"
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


class ConnectedPersonSite(PersonSite):
	"""A PersonSite with the Connected App the calling instance holds for the person's client."""

	def setUp(self):
		super().setUp()
		self.connected_app = frappe.get_doc(
			{
				"doctype": "Connected App",
				"provider_name": "Another instance",
				"client_id": self.person_client,
				"client_secret": "synthetic-test-secret-value",
				"authorization_uri": SERVICE_ISSUER + "/protocol/openid-connect/auth",
				"token_uri": SERVICE_ISSUER + "/protocol/openid-connect/token",
			}
		).insert()
		# nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit -- reviewed: the requests run on their own thread and connection, which see committed records only.
		frappe.db.commit()
		# Runs before _remove_person: the person's Token Cache goes before the person.
		self.addCleanup(self._remove_connected_app)

	def _remove_connected_app(self):
		frappe.db.rollback()
		remove_connected_app(self.connected_app.name)

	def connect(self, access_token: str, user: str | None = None, expires_in: int = 300):
		"""What the person's connecting to the Connected App leaves in Token Cache. Frappe commits it."""
		token_cache = frappe.new_doc("Token Cache")
		token_cache.connected_app = self.connected_app.name
		token_cache.user = user or self.person.name
		token_cache.update_data(
			{
				"access_token": access_token,
				"refresh_token": "synthetic-refresh-token",
				"expires_in": expires_in,
				"token_type": "Bearer",
			}
		)


class TestCallsAsUser(ConnectedPersonSite, IntegrationTestCase):
	"""The calling side: the token Frappe's Connected App holds for the person is sent, and nothing else."""

	def setUp(self):
		super().setUp()
		self.sent = []
		self.replies = []
		self.enterContext(patch.object(service_calls.requests, "request", side_effect=self._send))

	def _send(self, method, url, **kwargs):
		self.sent.append({"method": method, "url": url, **kwargs})
		return self.replies.pop(0) if self.replies else MagicMock(status_code=200)

	def _call(self, **kwargs):
		return call_instance_as_user("GET", PEER_URL + WHOAMI, self.connected_app.name, **kwargs)

	def test_the_persons_token_is_sent_with_the_callers_own_headers(self):
		token = self.person_token()
		self.connect(token)
		reply = call_instance_as_user(
			"POST",
			f"{PEER_URL}/api/method/ping",
			self.connected_app.name,
			user=self.person.name,
			headers={"X-Test": "1", "Authorization": "Bearer another"},
			json={"a": 1},
		)
		self.assertEqual(reply.status_code, 200)
		sent = self.sent[0]
		self.assertEqual(sent["headers"], {"X-Test": "1", "Authorization": f"Bearer {token}"})
		self.assertEqual(sent["json"], {"a": 1})
		self.assertEqual(sent["timeout"], service_calls.CALL_TIMEOUT_SECONDS)

	def test_the_signed_in_person_is_the_default(self):
		token = self.person_token()
		self.connect(token)
		# nosemgrep: frappe-semgrep-rules.rules.security.frappe-setuser -- reviewed: the call is made from the person's own session; the test's records stay Administrator's.
		frappe.set_user(self.person.name)
		self.addCleanup(frappe.set_user, "Administrator")
		self._call()
		self.assertEqual(self.sent[0]["headers"]["Authorization"], f"Bearer {token}")

	def test_a_person_who_has_not_connected_is_told_so_and_nothing_is_sent(self):
		with self.assertRaisesRegex(UserNotConnectedError, "has not connected"):
			self._call(user=self.person.name)
		self.assertEqual(self.sent, [])

	def test_a_connection_never_finished_is_not_refreshed(self):
		# What starting to connect leaves until the identity provider sends the person back.
		frappe.get_doc(
			{
				"doctype": "Token Cache",
				"connected_app": self.connected_app.name,
				"user": self.person.name,
				"state": "synthetic-state",
			}
		).insert(ignore_permissions=True)
		# nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit -- reviewed: as Frappe commits a Token Cache itself; removed in cleanup.
		frappe.db.commit()
		with (
			patch.object(OAuth2Session, "refresh_token") as refresh,
			self.assertRaisesRegex(UserNotConnectedError, "has not connected"),
		):
			self._call(user=self.person.name)
		refresh.assert_not_called()
		self.assertEqual(self.sent, [])

	def test_an_expired_token_is_refreshed_by_frappe_before_the_call(self):
		self.connect(self.person_token(), expires_in=-60)
		refreshed = {"access_token": self.person_token(), "expires_in": 300, "token_type": "Bearer"}
		with patch.object(OAuth2Session, "refresh_token", return_value=refreshed):
			self._call(user=self.person.name)
		self.assertEqual(self.sent[0]["headers"]["Authorization"], f"Bearer {refreshed['access_token']}")

	def test_a_token_frappe_cannot_refresh_is_not_sent(self):
		self.connect(self.person_token(), expires_in=-60)
		with (
			patch.object(OAuth2Session, "refresh_token", side_effect=ValueError("refused")),
			# Error Log is MyISAM: a row would outlive the test's rollback.
			patch.object(ConnectedApp, "log_error") as log_error,
			self.assertRaisesRegex(UserNotConnectedError, "could not be refreshed"),
		):
			self._call(user=self.person.name)
		log_error.assert_called_once_with("Token Refresh Error")
		self.assertEqual(self.sent, [])

	def test_a_token_issued_for_someone_else_is_not_sent(self):
		# Another person was signed in to the identity provider in the browser that connected.
		for token in (self.person_token(sub=str(uuid4())), "not-a-token"):
			with self.subTest(token=token):
				frappe.db.delete("Token Cache", {"connected_app": self.connected_app.name})
				self.connect(token)
				with self.assertRaisesRegex(UserNotConnectedError, "issued for someone else"):
					self._call(user=self.person.name)
		self.assertEqual(self.sent, [])

	def test_a_refusal_is_returned_as_it_is(self):
		self.connect(self.person_token())
		self.replies = [MagicMock(status_code=401)]
		self.assertEqual(self._call(user=self.person.name).status_code, 401)
		self.assertEqual(len(self.sent), 1)

	def test_the_call_takes_no_request_argument_that_could_replace_its_token(self):
		self.connect(self.person_token())
		with self.assertRaises(TypeError):
			self._call(user=self.person.name, auth=("user", "password"))
		self.assertEqual(self.sent, [])


class TestCallsAsUserThroughThisSite(ConnectedPersonSite, IntegrationTestCase):
	"""This site calls itself as if it were another instance, with the person's token from its Connected App.

	A real call between two instances with a real Keycloak is in test_two_instances.
	"""

	def setUp(self):
		super().setUp()
		self.enterContext(patch.object(service_calls.requests, "request", side_effect=self.through_this_site))

	def _call(self):
		return call_instance_as_user("GET", PEER_URL + WHOAMI, self.connected_app.name, user=self.person.name)

	def test_the_called_side_runs_the_request_as_the_person(self):
		self.connect(self.person_token())
		reply = self._call()
		self.assertEqual(reply.status_code, 200)
		self.assertEqual(reply.json()["message"], self.person.name)

	def test_a_person_unknown_to_the_called_side_is_refused(self):
		self.connect(self.person_token())
		# The called side binds people under a provider key of its own, which has no binding for this person.
		with patch.object(service_accounts, "get_provider_key", return_value="another-instance"):
			self.assertEqual(self._call().status_code, 401)

	def test_entra_id_end_to_end(self):
		tenant = self.bind_entra_identity()
		self.connect(self.entra_person_token(tenant))
		reply = self._call()
		self.assertEqual(reply.status_code, 200)
		self.assertEqual(reply.json()["message"], self.person.name)
