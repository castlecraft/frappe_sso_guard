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


def logged_events(capsys):
	return [json.loads(line) for line in capsys.readouterr().out.splitlines()]


def test_event_is_logged_and_persisted(mock_frappe, capsys):
	mock_frappe.local.site = "site.example.org"

	audit.log_audit_event("Sign In", "Success", user="sso.user@example.com", ip_address="192.0.2.1")

	# A line at INFO, which frappe.logger would drop: its level is WARNING on a development server, ERROR in production.
	(event,) = logged_events(capsys)
	assert event["event_type"] == "Sign In"
	assert event["ip_address"] == "192.0.2.1"
	assert event["site"] == "site.example.org"

	record = mock_frappe.get_doc.call_args.args[0]
	assert record["doctype"] == "SSO Identity Assignment Log"
	assert record["user"] == "sso.user@example.com"
	mock_frappe.get_doc.return_value.insert.assert_called_once_with(ignore_permissions=True)


def test_the_time_logged_is_utc(capsys):
	audit.log_audit_event("Sign In", "Success")

	(event,) = logged_events(capsys)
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
def test_failed_events_are_logged_as_warnings(mocker, status, level):
	log = mocker.spy(audit.audit_logger, "log")

	audit.log_audit_event("Sign In", status)

	assert log.call_args.args[0] == level


@pytest.mark.security
def test_unauthenticated_events_are_not_persisted(mock_frappe, capsys):
	audit.log_audit_event("Sign In", "Refused", persist=False)

	assert len(logged_events(capsys)) == 1
	mock_frappe.get_doc.assert_not_called()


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
