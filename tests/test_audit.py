# Copyright (c) 2026, International Committee of the Red Cross and contributors
# For license information, please see license.txt

import json
import logging
from datetime import datetime

import pytest

from frappe_sso_guard.services import audit

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def fixed_time(mocker):
	# The real now_datetime reads the site's time zone, which needs a site.
	mocker.patch.object(audit, "now_datetime", return_value=datetime(2026, 1, 15, 9, 30))


def logged(mock_frappe):
	"""The level and the fields of the last call to the logger."""
	level, message = mock_frappe.logger.return_value.log.call_args.args
	return level, json.loads(message)


def test_event_is_logged_and_persisted(mock_frappe):
	mock_frappe.local.site = "site.example.org"

	audit.log_audit_event("Sign In", "Success", user="sso.user@example.com", ip_address="192.0.2.1")

	mock_frappe.logger.assert_called_with("frappe_sso_guard")
	# Frappe's level would drop INFO: it is WARNING on a development server, ERROR in production.
	mock_frappe.logger.return_value.setLevel.assert_called_with(logging.INFO)
	_, event = logged(mock_frappe)
	assert event["event_type"] == "Sign In"
	assert event["ip_address"] == "192.0.2.1"
	assert event["site"] == "site.example.org"

	record = mock_frappe.get_doc.call_args.args[0]
	assert record["doctype"] == "SSO Identity Assignment Log"
	assert record["user"] == "sso.user@example.com"
	mock_frappe.get_doc.return_value.insert.assert_called_once_with(ignore_permissions=True)


def test_the_time_logged_is_utc(mock_frappe):
	audit.log_audit_event("Sign In", "Success")

	_, event = logged(mock_frappe)
	assert datetime.fromisoformat(event["timestamp"]).utcoffset().total_seconds() == 0


@pytest.mark.parametrize(
	"status, level",
	[
		("Success", logging.INFO),
		("Warning", logging.INFO),
		("Refused", logging.WARNING),
		("Error", logging.WARNING),
	],
)
def test_failed_events_are_logged_as_warnings(mock_frappe, status, level):
	audit.log_audit_event("Sign In", status)

	assert logged(mock_frappe)[0] == level


def test_the_json_log_format_gets_the_fields_as_extra(mock_frappe, mocker):
	mocker.patch.object(audit.frappe_logger, "json_logging", True, create=True)

	audit.log_audit_event("Sign In", "Success", user="sso.user@example.com")

	call = mock_frappe.logger.return_value.log.call_args
	assert call.args == (logging.INFO, "Sign In")
	assert call.kwargs["extra"]["user"] == "sso.user@example.com"


@pytest.mark.security
def test_unauthenticated_events_are_not_persisted(mock_frappe):
	audit.log_audit_event("Sign In", "Refused", persist=False)

	mock_frappe.logger.return_value.log.assert_called_once()
	mock_frappe.get_doc.assert_not_called()


def test_logger_failure_does_not_fail_the_sign_in(mock_frappe):
	mock_frappe.logger.side_effect = PermissionError("log file")

	audit.log_audit_event("Sign In", "Success")

	mock_frappe.log_error.assert_called_once()
	mock_frappe.get_doc.assert_called_once()


def test_request_ip_is_used_when_none_is_passed(mock_frappe):
	mock_frappe.local.request_ip = "192.0.2.2"
	audit.log_audit_event("Sign In", "Success")
	assert mock_frappe.get_doc.call_args.args[0]["ip_address"] == "192.0.2.2"


def test_database_failure_does_not_fail_the_sign_in(mock_frappe):
	mock_frappe.get_doc.return_value.insert.side_effect = RuntimeError("database unavailable")

	audit.log_audit_event("Sign In", "Success")

	mock_frappe.log_error.assert_called_once()


def test_administrators_are_mailed_with_the_message_escaped(mock_frappe):
	mock_frappe.db.get_single_value.return_value = "first@example.com, second@example.com,"

	audit.notify_administrators("Subject", "<script>claim</script>")

	mail = mock_frappe.sendmail.call_args.kwargs
	assert mail["recipients"] == ["first@example.com", "second@example.com"]
	assert "<script>" not in mail["message"]


@pytest.mark.parametrize("recipients", [None, "", " , "])
def test_no_mail_without_recipients(mock_frappe, recipients):
	mock_frappe.db.get_single_value.return_value = recipients

	audit.notify_administrators("Subject", "Message")

	mock_frappe.sendmail.assert_not_called()


def test_mail_failure_is_logged_and_not_raised(mock_frappe):
	mock_frappe.db.get_single_value.return_value = "first@example.com"
	mock_frappe.sendmail.side_effect = RuntimeError("mail unavailable")

	audit.notify_administrators("Subject", "Message")

	mock_frappe.log_error.assert_called_once()
