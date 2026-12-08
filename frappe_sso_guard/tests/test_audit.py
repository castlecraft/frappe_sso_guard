# Copyright (c) 2026, International Committee of the Red Cross and contributors
# For license information, please see license.txt

import json
import logging
from datetime import datetime
from unittest.mock import patch

import frappe
from frappe.tests import UnitTestCase
from frappe.utils import logger as frappe_logger

from frappe_sso_guard.services import audit


class TestLogAuditEvent(UnitTestCase):
	def setUp(self):
		for name in ("get_doc", "log_error"):
			method_patch = patch.object(frappe, name)
			setattr(self, name, method_patch.start())
			self.addCleanup(method_patch.stop)

		# The real one reads the time zone through frappe.get_doc, which would cache the mock above.
		time_patch = patch.object(audit, "now_datetime", return_value=datetime(2026, 1, 15, 9, 30))
		time_patch.start()
		self.addCleanup(time_patch.stop)

	def _log(self, *args, **kwargs) -> list[logging.LogRecord]:
		with self.assertLogs(audit.get_audit_logger(), logging.INFO) as logs:
			audit.log_audit_event(*args, **kwargs)
		return logs.records

	def test_event_is_logged_and_persisted(self):
		(record,) = self._log("Sign In", "Success", user="sso.user@example.com", ip_address="192.0.2.1")

		event = json.loads(record.getMessage())
		self.assertEqual(event["event_type"], "Sign In")
		self.assertEqual(event["ip_address"], "192.0.2.1")
		self.assertEqual(event["site"], frappe.local.site)
		self.assertEqual(datetime.fromisoformat(event["timestamp"]).utcoffset().total_seconds(), 0)

		row = self.get_doc.call_args.args[0]
		self.assertEqual(row["doctype"], "SSO Identity Assignment Log")
		self.assertEqual(row["user"], "sso.user@example.com")
		self.get_doc.return_value.insert.assert_called_once_with(ignore_permissions=True)

	def test_info_events_pass_whatever_frappes_level(self):
		# Frappe gives its loggers ERROR in production, and set_log_level gives them its own level again.
		audit.get_audit_logger().setLevel(logging.ERROR)

		self.assertTrue(audit.get_audit_logger().isEnabledFor(logging.INFO))

	def test_the_json_log_format_gets_the_fields_as_extra(self):
		with patch.object(frappe_logger, "json_logging", True, create=True):
			(record,) = self._log("Sign In", "Success", user="sso.user@example.com", details={"acr": "mfa"})

		self.assertEqual(record.getMessage(), "Sign In")
		self.assertEqual(record.event, "sso_audit")
		self.assertEqual(record.user, "sso.user@example.com")
		self.assertEqual(record.details, {"acr": "mfa"})

	def test_logger_failure_does_not_fail_the_sign_in(self):
		with patch.object(frappe, "logger", side_effect=PermissionError("log file")):
			audit.log_audit_event("Sign In", "Success")

		self.log_error.assert_called_once()
		self.get_doc.assert_called_once()

	def test_failed_events_are_logged_as_warnings(self):
		for status, level in (("Success", "INFO"), ("Refused", "WARNING"), ("Error", "WARNING")):
			with self.subTest(status=status):
				(record,) = self._log("Sign In", status)
				self.assertEqual(record.levelname, level)

	def test_unauthenticated_events_are_not_persisted(self):
		self.assertEqual(len(self._log("Sign In", "Refused", persist=False)), 1)
		self.get_doc.assert_not_called()

	def test_request_ip_is_used_when_none_is_passed(self):
		self.addCleanup(setattr, frappe.local, "request_ip", frappe.local.request_ip)
		frappe.local.request_ip = "192.0.2.2"

		self._log("Sign In", "Success")

		self.assertEqual(self.get_doc.call_args.args[0]["ip_address"], "192.0.2.2")

	def test_database_failure_does_not_fail_the_sign_in(self):
		self.get_doc.return_value.insert.side_effect = RuntimeError("database unavailable")

		audit.log_audit_event("Sign In", "Success")

		self.log_error.assert_called_once()


class TestNotifyAdministrators(UnitTestCase):
	def setUp(self):
		for name in ("sendmail", "log_error"):
			method_patch = patch.object(frappe, name)
			setattr(self, name, method_patch.start())
			self.addCleanup(method_patch.stop)

	def _recipients(self, value):
		return patch.object(frappe.db, "get_single_value", return_value=value)

	def test_mail_is_sent_with_the_message_escaped(self):
		with self._recipients("first@example.com, second@example.com,"):
			audit.notify_administrators("Subject", "<script>claim</script>")

		mail = self.sendmail.call_args.kwargs
		self.assertEqual(mail["recipients"], ["first@example.com", "second@example.com"])
		self.assertNotIn("<script>", mail["message"])

	def test_no_mail_without_recipients(self):
		for value in (None, "", " , "):
			with self.subTest(value=value), self._recipients(value):
				audit.notify_administrators("Subject", "Message")
		self.sendmail.assert_not_called()

	def test_mail_failure_is_logged_and_not_raised(self):
		self.sendmail.side_effect = RuntimeError("mail unavailable")

		with self._recipients("first@example.com"):
			audit.notify_administrators("Subject", "Message")

		self.log_error.assert_called_once()
