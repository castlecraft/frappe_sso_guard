# Copyright (c) 2026, International Committee of the Red Cross and contributors
# For license information, please see license.txt

import json
import time
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlencode, urlparse
from uuid import uuid4

import frappe
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from frappe.tests.test_api import make_request
from frappe.utils import get_test_client

from frappe_sso_guard.guard import service_accounts

SERVICE_ISSUER = "https://keycloak.example.org/realms/service-account-test"
SERVICE_AUDIENCE = "frappe-api"
WHOAMI = "/api/method/frappe.auth.get_logged_user"
# Where a test sends a call meant for another instance; through_this_site serves it here.
PEER_URL = "https://peer.example.org"


def refusal_reasons(logs, event_type: str) -> list[str]:
	"""The reasons of the refusals of this type that assertLogs caught on the audit logger."""
	events = (json.loads(record.getMessage()) for record in logs.records)
	return [event["details"]["reason"] for event in events if event["event_type"] == event_type]


def remove_traces_of_deleted(doctype: str, names: tuple[str, ...]) -> None:
	"""A test that had to commit its records also commits what deleting them leaves behind."""
	if not names:
		return
	frappe.db.delete("Deleted Document", {"deleted_doctype": doctype, "deleted_name": ("in", names)})
	subjects = tuple(f"{doctype} {name}" for name in names)
	# reference_doctype leads an index; the subject alone would read every comment on a large site.
	frappe.db.delete(
		"Comment", {"reference_doctype": doctype, "comment_type": "Deleted", "subject": ("in", subjects)}
	)


def retry_on_conflict(function, *args, attempts: int = 10):
	"""Runs a cleanup that ends in a commit, again from a rollback for as long as the database refuses it.

	On a shared development site other processes write the same tables. MariaDB then reports a deadlock or,
	with innodb_snapshot_isolation, a row changed since the transaction read it (error 1020); Frappe raises
	both as QueryDeadlockError. Commit what must stay before calling it.
	"""
	for attempt in range(1, attempts + 1):
		try:
			return function(*args)
		except frappe.QueryDeadlockError:
			frappe.db.rollback()
			if attempt == attempts:
				raise
			time.sleep(attempt)


def delete_user(user: str, attempts: int = 10, force: bool = False) -> None:
	"""Deletes a test User committed for other threads to see, with the Contact Frappe made for it and what
	deleting both leaves behind.

	Deleting a User only unlinks its Contact. It also clears Contact.user, which has no index, so the update
	locks every Contact and deadlocks with any other process writing contacts on a shared development site.
	"""
	retry_on_conflict(_delete_user, user, force, attempts=attempts)


def _delete_user(user: str, force: bool) -> None:
	contacts = tuple(frappe.get_all("Contact", filters={"user": user}, pluck="name"))
	for contact in contacts:
		frappe.delete_doc("Contact", contact, force=True, ignore_permissions=True, delete_permanently=True)
	remove_traces_of_deleted("Contact", contacts)
	if frappe.db.exists("User", user):
		frappe.delete_doc("User", user, force=force, delete_permanently=True)
	remove_traces_of_deleted_users((user,))
	# nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit -- reviewed: the user was committed for other threads to see, so its removal and what that left behind are committed too.
	frappe.db.commit()


def remove_connected_app(connected_app: str) -> None:
	"""Removes a Connected App committed for other threads to see, with its Token Caches and what deleting
	them leaves behind. Deleting the Token Cache rows alone would leave their scopes."""
	token_caches = tuple(
		frappe.get_all("Token Cache", filters={"connected_app": connected_app}, pluck="name")
	)
	for token_cache in token_caches:
		frappe.delete_doc("Token Cache", token_cache, ignore_permissions=True, delete_permanently=True)
	frappe.delete_doc("Connected App", connected_app, ignore_permissions=True, delete_permanently=True)
	remove_traces_of_deleted("Token Cache", token_caches)
	remove_traces_of_deleted("Connected App", (connected_app,))
	# nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit -- reviewed: the Connected App was committed for other threads to see, so its removal is committed too.
	frappe.db.commit()


def remove_traces_of_deleted_users(users: tuple[str, ...]) -> None:
	# Deleting a User ends its sessions, which logs that, and deletes its Notification Settings.
	frappe.db.delete("Activity Log", {"user": ("in", users)})
	remove_traces_of_deleted("User", users)
	remove_traces_of_deleted("Notification Settings", users)


class SignedTokenSite:
	"""For an IntegrationTestCase: the site set to accept tokens its pinned issuer signs for a client.

	Requests go through the real request pipeline on their own thread, so what a test makes for them is
	committed and removed afterwards. The tokens are signed with a local key that stands in for the identity
	provider's.
	"""

	@classmethod
	def setUpClass(cls):
		super().setUpClass()
		cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

	def setUp(self):
		# nosemgrep: frappe-semgrep-rules.rules.security.frappe-setuser -- reviewed: the test's own records are made as Administrator, the requests run as the user the token maps to.
		frappe.set_user("Administrator")
		self.subject = str(uuid4())
		self.calls = 0
		self.client_id = f"service-{self.subject}"
		self.client = get_test_client(use_cookies=False)
		# get_site_config also runs on the thread serving each HTTP request.
		read_config = frappe.get_site_config
		self.config = {"sso_issuer": SERVICE_ISSUER, "sso_service_token_audience": SERVICE_AUDIENCE}
		self.enterContext(patch.dict(frappe.conf, self.config))
		self.enterContext(
			patch.object(
				frappe, "get_site_config", lambda **kw: frappe._dict({**read_config(**kw), **self.config})
			)
		)
		self.enterContext(
			patch.object(
				service_accounts,
				"get_openid_configuration",
				return_value={"jwks_uri": SERVICE_ISSUER + "/certs"},
			)
		)
		jwks = self.enterContext(patch.object(service_accounts, "get_jwk_client")).return_value
		# Fixed here: a token signed by any other key must fail, as it would against the real key set.
		jwks.get_signing_key_from_jwt.return_value = SimpleNamespace(key=self.key.public_key())
		self.use_idp_type("Keycloak")

	def set_config(self, **values):
		"""Sets site config for this test, both here and on the thread serving each request."""
		self.config.update(values)
		frappe.conf.update(values)

	def use_idp_type(self, idp_type: str):
		saved = frappe.db.get_single_value("SSO Identity Settings", "idp_type", cache=False)
		frappe.db.set_single_value("SSO Identity Settings", "idp_type", idp_type)
		# nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit -- reviewed: the requests on their own connection must read the type; restored in cleanup.
		frappe.db.commit()
		self.addCleanup(self._restore_idp_type, saved)

	def _restore_idp_type(self, saved: str | None):
		frappe.db.set_single_value("SSO Identity Settings", "idp_type", saved)
		# nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit -- reviewed: puts back the site's own type, which use_idp_type committed.
		frappe.db.commit()

	def keycloak_claims(self, drop: tuple[str, ...] = (), **overrides) -> dict:
		now = int(time.time())
		claims = {
			"iss": SERVICE_ISSUER,
			"aud": SERVICE_AUDIENCE,
			"azp": self.client_id,
			"sub": self.subject,
			"typ": "Bearer",
			"iat": now,
			"exp": now + 300,
			**overrides,
		}
		return {name: value for name, value in claims.items() if name not in drop}

	def entra_claims(self, drop: tuple[str, ...] = (), **overrides) -> dict:
		"""An Entra ID v2.0 app-only access token's claims: no typ, the client in azp, no scp."""
		now = int(time.time())
		claims = {
			"iss": SERVICE_ISSUER,
			"aud": SERVICE_AUDIENCE,
			"azp": self.client_id,
			"azpacr": "1",
			"sub": self.subject,
			"oid": self.subject,
			"tid": str(uuid4()),
			"ver": "2.0",
			"roles": ["Frappe.Call"],
			"iat": now,
			"nbf": now,
			"exp": now + 300,
			**overrides,
		}
		return {name: value for name, value in claims.items() if name not in drop}

	def sign(self, claims: dict) -> str:
		return jwt.encode(claims, self.key, algorithm="RS256")

	def get(self, token, path=WHOAMI, scheme="Bearer"):
		return make_request(
			target=self.client.get,
			args=(path,),
			kwargs={"headers": {"Authorization": f"{scheme} {token}"}, "buffered": True},
			site=frappe.local.site,
		)

	def through_this_site(
		self, method, url, params=None, json=None, data=None, headers=None, timeout=None, **kwargs
	):
		"""Stands in for requests.request: sends a call meant for another instance to this site instead."""
		self.calls += 1
		parts = urlparse(url)
		query = "&".join(part for part in (parts.query, urlencode(params or {}, doseq=True)) if part)
		reply = make_request(
			target=getattr(self.client, method.lower()),
			args=(f"{parts.path}?{query}" if query else parts.path,),
			kwargs={"headers": headers, "json": json, "data": data, "buffered": True},
			site=frappe.local.site,
		)
		return SimpleNamespace(status_code=reply.status_code, json=lambda: reply.json)


class ServiceAccountSite(SignedTokenSite):
	"""A SignedTokenSite with an integration user, to which SSO Service Account maps the client and
	subject."""

	def setUp(self):
		super().setUp()
		self.email = f"{self.client_id}@example.org"
		self.user = frappe.get_doc(
			{
				"doctype": "User",
				"email": self.email,
				"first_name": "Integration",
				"user_type": "Website User",
				"send_welcome_email": 0,
			}
		).insert()
		self.mapping = frappe.get_doc(
			{
				"doctype": "SSO Service Account",
				"client_id": self.client_id,
				"subject": self.subject,
				"user": self.user.name,
				"enabled": 1,
			}
		).insert()
		# nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit -- reviewed: the requests run on their own thread and connection, which see committed records only.
		frappe.db.commit()
		self.addCleanup(self._remove_records)

	def _remove_records(self):
		frappe.db.rollback()
		frappe.delete_doc("SSO Service Account", self.mapping.name, delete_permanently=True)
		remove_traces_of_deleted("SSO Service Account", (self.mapping.name,))
		frappe.db.delete("SSO Identity Assignment Log", {"user": self.user.name})
		# nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit -- reviewed: removes the records setUp committed, before the user, whose deletion may be retried.
		frappe.db.commit()
		delete_user(self.user.name)
