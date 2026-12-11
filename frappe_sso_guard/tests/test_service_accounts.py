# Copyright (c) 2026, International Committee of the Red Cross and contributors
# For license information, please see license.txt

import json
from unittest.mock import patch
from uuid import uuid4

import frappe
from cryptography.hazmat.primitives.asymmetric import rsa
from frappe.core.doctype.user.user import generate_keys
from frappe.tests import IntegrationTestCase

from frappe_sso_guard.services.audit import get_audit_logger
from frappe_sso_guard.tests.utils import SERVICE_ISSUER, ServiceAccountSite, refusal_reasons


class TestServiceAccounts(ServiceAccountSite, IntegrationTestCase):
	"""Use the real request pipeline, database mappings, and signed JWTs with a local test signing key."""

	def _token(self, **overrides):
		return self.sign(self.keycloak_claims(**overrides))

	def test_mapped_token_uses_frappe_permissions(self):
		token = self._token()
		reply = self.get(token)
		self.assertEqual(reply.status_code, 200)
		self.assertEqual(reply.json["message"], self.email)
		# get_list requires the doctype argument, exercising form_dict preservation as well as permissions.
		self.assertEqual(
			self.get(token, "/api/method/frappe.client.get_list?doctype=SSO%20Service%20Account").status_code,
			403,
		)

	def test_token_requires_signed_access_claims_and_exact_mapping(self):
		for override in (
			{"iss": SERVICE_ISSUER + "-other"},
			{"aud": "another-api"},
			{"exp": 1},
			{"typ": "ID"},
			{"sub": str(uuid4()), "email": self.email},
			{"azp": self.client_id.upper()},
		):
			with self.subTest(override=override):
				self.assertEqual(self.get(self._token(**override)).status_code, 401)
		other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
		with patch.object(self, "key", other_key):
			self.assertEqual(self.get(self._token()).status_code, 401)

	def test_accepted_and_refused_tokens_are_logged_for_the_soc(self):
		with self.assertLogs(get_audit_logger(), "INFO") as logs:
			self.assertEqual(self.get(self._token()).status_code, 200)
			self.assertEqual(self.get(self._token(aud="another-api")).status_code, 401)
		events = [json.loads(record.getMessage()) for record in logs.records]
		accepted, refused = [event for event in events if event["event_type"].startswith("Service Token")]

		self.assertEqual(accepted["event_type"], "Service Token Accepted")
		self.assertEqual(accepted["user"], self.email)
		self.assertEqual(accepted["details"]["client_id"], self.client_id)
		self.assertEqual(refused["event_type"], "Service Token Refused")
		self.assertEqual(refused["status"], "Refused")
		self.assertEqual(refused["details"]["reason"], "InvalidAudienceError")
		# One comes with each call, and the other authenticates nobody: neither is kept in the table.
		self.assertFalse(
			frappe.db.exists("SSO Identity Assignment Log", {"event_type": ("like", "Service Token%")})
		)

	def test_revoking_mapping_or_disabling_user_rejects_existing_token(self):
		token = self._token()
		self.mapping.enabled = 0
		self.mapping.save()
		# nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit -- reviewed: the request runs on its own thread and connection, which see committed changes only.
		frappe.db.commit()
		self.assertEqual(self.get(token).status_code, 401)
		self.mapping.enabled = 1
		self.mapping.save()
		frappe.db.set_value("User", self.user.name, "enabled", 0)
		# nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit -- reviewed: the request runs on its own thread and connection, which see committed changes only.
		frappe.db.commit()
		self.assertEqual(self.get(token).status_code, 401)

	def test_rejects_mapping_to_administrator(self):
		self.mapping.user = "Administrator"
		with self.assertRaises(frappe.ValidationError):
			self.mapping.save()

	def test_native_api_key_still_works_and_service_tokens_require_opt_in(self):
		keys = generate_keys(self.email)
		# nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit -- reviewed: the request runs on its own thread and connection, which see committed changes only.
		frappe.db.commit()
		reply = self.get(f"{keys['api_key']}:{keys['api_secret']}", scheme="token")
		self.assertEqual(reply.status_code, 200)
		self.assertEqual(reply.json["message"], self.email)
		self.set_config(sso_service_token_audience="")
		self.assertEqual(self.get(self._token()).status_code, 401)

	def test_rechecks_roles_and_ip_restrictions(self):
		token = self._token()
		self.user.restrict_ip = "192.0.2.15"
		self.user.save()
		# nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit -- reviewed: the request runs on its own thread and connection, which see committed changes only.
		frappe.db.commit()
		# Frappe checks the IP restriction again after the auth hooks: the reason shows that the guard
		# refused first.
		with self.assertLogs(get_audit_logger(), "WARNING") as logs:
			self.assertEqual(self.get(token).status_code, 401)
		self.assertEqual(
			refusal_reasons(logs, "Service Token Refused"),
			["The mapped user may not sign in from this IP address"],
		)
		self.user.restrict_ip = ""
		self.user.add_roles("System Manager")
		# nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit -- reviewed: the request runs on its own thread and connection, which see committed changes only.
		frappe.db.commit()
		with self.assertLogs(get_audit_logger(), "WARNING") as logs:
			self.assertEqual(self.get(token).status_code, 401)
		self.assertEqual(
			refusal_reasons(logs, "Service Token Refused"),
			["The mapped user cannot sign in with a service token"],
		)

	# Keycloak marks an access token with typ; Entra ID does not, and each is held to its own marks

	def test_keycloak_token_needs_its_bearer_type(self):
		self.assertEqual(self.get(self.sign(self.keycloak_claims(drop=("typ",)))).status_code, 401)
		self.assertEqual(self.get(self.sign(self.entra_claims())).status_code, 401)

	def test_entra_app_only_token_uses_the_mapped_user(self):
		self.use_idp_type("Entra ID")
		for claims in (self.entra_claims(), self.entra_claims(idtyp="app")):
			with self.subTest(claims=claims):
				reply = self.get(self.sign(claims))
				self.assertEqual(reply.status_code, 200)
				self.assertEqual(reply.json["message"], self.email)

	def test_entra_token_must_be_a_v2_token_issued_to_the_application_itself(self):
		self.use_idp_type("Entra ID")
		for claims in (
			# Issued for a person: delegated scopes, or the token type Entra ID adds where configured.
			self.entra_claims(scp="user_impersonation"),
			self.entra_claims(idtyp="user"),
			# A v1.0 token, which names its client in appid.
			self.entra_claims(drop=("azp",), appid=self.client_id, ver="1.0"),
			self.entra_claims(ver="1.0"),
			self.entra_claims(drop=("ver",)),
			self.entra_claims(aud="another-api"),
			self.entra_claims(exp=1),
			self.entra_claims(sub=str(uuid4())),
		):
			with self.subTest(claims=claims):
				self.assertEqual(self.get(self.sign(claims)).status_code, 401)

	def test_an_entra_site_refuses_a_keycloak_shaped_token(self):
		# It carries no ver, so the Entra ID setting gives Keycloak tokens no way around their own marks.
		self.use_idp_type("Entra ID")
		self.assertEqual(self.get(self._token()).status_code, 401)
