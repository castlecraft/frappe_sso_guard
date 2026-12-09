# Copyright (c) 2026, International Committee of the Red Cross and contributors
# For license information, please see license.txt

import unittest
from unittest.mock import MagicMock, patch

import frappe

from frappe_sso_guard.guard.session_guard import enforce_session_guard, impersonate, log_logout


class TestSessionGuard(unittest.TestCase):
	def setUp(self):
		frappe.flags.oidc_session_authorized = False
		# The users here do not exist, so the audit entry fails and logs that, and Error Log is
		# MyISAM: its rows outlive a rollback.
		log_error = patch.object(frappe, "log_error")
		log_error.start()
		self.addCleanup(log_error.stop)
		# A site with its identity provider: without one, the guard holds no one to it
		issuer = patch.dict(frappe.conf, {"sso_issuer": "https://idp.example.org/realms/test"})
		issuer.start()
		self.addCleanup(issuer.stop)

	def tearDown(self):
		frappe.flags.oidc_session_authorized = False

	def test_guest_is_always_allowed(self):
		"""Guest is permitted through."""
		mock_lm = MagicMock(user="Guest")
		enforce_session_guard(mock_lm)

	def test_cli_bench_browse_bypass(self):
		"""CLI executions (bench browse) have http_request = None and are allowed."""
		mock_lm = MagicMock(user="Administrator")
		frappe.local.http_request = None
		try:
			with patch("frappe_sso_guard.guard.session_guard.log_audit_event") as log:
				enforce_session_guard(mock_lm)
			self.assertEqual(log.call_args.kwargs["event_type"], "Admin CLI Bypass")
		finally:
			if hasattr(frappe.local, "http_request"):
				delattr(frappe.local, "http_request")

	def test_administrator_is_refused_when_sso_is_not_forced(self):
		mock_lm = MagicMock(user="Administrator")
		frappe.local.http_request = MagicMock()
		try:
			with (
				# A site may name Administrator as its break-glass account, which would let it through.
				patch.dict(frappe.conf, {"force_sso": 0, "sso_break_glass_user": None}),
				patch(
					"frappe_sso_guard.guard.session_guard.is_bound_to_identity_provider", return_value=False
				),
				patch("frappe_sso_guard.guard.session_guard.log_audit_event"),
				self.assertRaises(frappe.PermissionError),
			):
				enforce_session_guard(mock_lm)
		finally:
			if hasattr(frappe.local, "http_request"):
				delattr(frappe.local, "http_request")

	def test_bound_user_is_refused_when_sso_is_not_forced(self):
		"""A site serving people the provider does not know still holds its staff to the provider."""
		mock_lm = MagicMock(user="bound_user@example.com")
		frappe.local.http_request = MagicMock()
		try:
			with (
				patch.dict(frappe.conf, {"force_sso": 0}),
				patch(
					"frappe_sso_guard.guard.session_guard.is_bound_to_identity_provider", return_value=True
				),
				self.assertRaises(frappe.PermissionError),
			):
				enforce_session_guard(mock_lm)
		finally:
			if hasattr(frappe.local, "http_request"):
				delattr(frappe.local, "http_request")

	def test_oidc_authorized_flag_allowed(self):
		"""Logins authorized by our callback (frappe.flags.oidc_session_authorized) are allowed."""
		mock_lm = MagicMock(user="test_sso_user@example.com")
		frappe.flags.oidc_session_authorized = True

		frappe.local.http_request = MagicMock()
		try:
			enforce_session_guard(mock_lm)
		finally:
			if hasattr(frappe.local, "http_request"):
				delattr(frappe.local, "http_request")

	@patch.dict(frappe.conf, {"force_sso": 1})
	def test_unauthorized_web_login_refused_when_force_sso(self):
		"""Any unauthorized web login is rejected when force_sso == 1."""
		mock_lm = MagicMock(user="direct_user@example.com")
		frappe.flags.oidc_session_authorized = False

		frappe.local.http_request = MagicMock()
		try:
			with self.assertRaises(frappe.PermissionError):
				enforce_session_guard(mock_lm)
		finally:
			if hasattr(frappe.local, "http_request"):
				delattr(frappe.local, "http_request")

	def test_logout_is_logged(self):
		self.assertIn("frappe_sso_guard.guard.session_guard.log_logout", frappe.get_hooks("on_logout"))
		with (
			patch.dict(frappe.session, {"user": "sso.person@example.org"}),
			patch("frappe_sso_guard.guard.session_guard.log_audit_event") as log,
		):
			log_logout(MagicMock())
		log.assert_called_once_with(event_type="Logout", status="Success", user="sso.person@example.org")

	def test_logout_is_not_logged_for_guest_or_without_an_identity_provider(self):
		with patch("frappe_sso_guard.guard.session_guard.log_audit_event") as log:
			with patch.dict(frappe.session, {"user": "Guest"}):
				log_logout(MagicMock())
			with (
				patch.dict(frappe.session, {"user": "sso.person@example.org"}),
				patch.dict(frappe.conf, {"sso_issuer": ""}),
			):
				log_logout(MagicMock())
		log.assert_not_called()


class TestImpersonation(unittest.TestCase):
	def test_impersonate_routes_to_the_guard(self):
		self.assertEqual(
			frappe.override_whitelisted_method("frappe.core.doctype.user.user.impersonate"),
			"frappe_sso_guard.guard.session_guard.impersonate",
		)

	def test_administrator_is_refused_with_an_identity_provider(self):
		"""Refused before Frappe's method logs the impersonation as done and alerts the user."""
		frappe.set_user("Administrator")
		with (
			patch.dict(frappe.conf, {"sso_issuer": "https://idp.example.org/realms/test", "force_sso": 0}),
			patch("frappe_sso_guard.guard.session_guard.log_audit_event") as log,
			patch("frappe_sso_guard.guard.session_guard.notify_administrators"),
			patch("frappe.core.doctype.user.user.impersonate") as frappe_impersonate,
			self.assertRaises(frappe.PermissionError),
		):
			impersonate("someone@example.com", "support")

		frappe_impersonate.assert_not_called()
		self.assertEqual(log.call_args.kwargs["event_type"], "Impersonation Refused")
		self.assertEqual(log.call_args.kwargs["user"], "Administrator")

	def test_site_config_allows_it(self):
		"""sso_allow_impersonation hands over to Frappe and lets its session past the on_login guard."""
		frappe.set_user("Administrator")
		frappe.local.http_request = MagicMock()

		def frappe_impersonate(user, reason):
			# What Frappe's method does through post_login
			enforce_session_guard(MagicMock(user=user))

		try:
			with (
				patch.dict(
					frappe.conf,
					{
						"sso_issuer": "https://idp.example.org/realms/test",
						"force_sso": 1,
						"sso_allow_impersonation": 1,
					},
				),
				patch("frappe_sso_guard.guard.session_guard.log_audit_event") as log,
				patch("frappe_sso_guard.guard.session_guard.notify_administrators"),
				patch("frappe.core.doctype.user.user.impersonate", side_effect=frappe_impersonate),
			):
				impersonate("someone@example.com", "support")
		finally:
			delattr(frappe.local, "http_request")

		self.assertEqual(log.call_args.kwargs["event_type"], "Impersonation Allowed")
		self.assertEqual(log.call_args.kwargs["user"], "Administrator")
		self.assertFalse(frappe.flags.sso_impersonation_authorized)

	def test_frappe_decides_without_an_identity_provider(self):
		with (
			patch.dict(frappe.conf, {"sso_issuer": None}),
			patch("frappe.core.doctype.user.user.impersonate") as frappe_impersonate,
		):
			impersonate("someone@example.com", "support")

		frappe_impersonate.assert_called_once_with("someone@example.com", "support")
