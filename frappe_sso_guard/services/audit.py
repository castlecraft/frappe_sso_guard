# Copyright (c) 2026, International Committee of the Red Cross and contributors
# For license information, please see license.txt

import json
import logging
import sys
from datetime import UTC, datetime
from typing import Any

import frappe
from frappe.utils import now_datetime
from frappe.utils.data import escape_html

LOGGER_NAME = "frappe_sso_guard.audit"


class _StdoutHandler(logging.StreamHandler):
	"""Writes to sys.stdout as it is when the line is written, so a stdout replaced after import still gets it."""

	def __init__(self):
		super().__init__(sys.stdout)

	@property
	def stream(self):
		return sys.stdout

	@stream.setter
	def stream(self, value):
		pass


def _create_audit_logger() -> logging.Logger:
	"""The logger the SOC reads from the pod's stdout, one JSON object per line.

	Not frappe.logger: it keeps Frappe's level, which drops a line below WARNING on a development server and below
	ERROR in production, and every event must reach the SOC.
	"""
	logger = logging.getLogger(LOGGER_NAME)
	if not logger.handlers:
		handler = _StdoutHandler()
		handler.setFormatter(logging.Formatter("%(message)s"))
		logger.addHandler(handler)
	logger.setLevel(logging.INFO)
	logger.propagate = False
	return logger


audit_logger = _create_audit_logger()


def log_audit_event(
	event_type: str,
	status: str,
	user: str | None = None,
	idp_identifier: str | None = None,
	details: dict[str, Any] | None = None,
	ip_address: str | None = None,
	persist: bool = True,
) -> None:
	"""Logs an identity / SSO security event dual-written to:

	1. stdout, as one JSON line of the audit logger, for the SOC;
	2. SSO Identity Assignment Log DocType (in-Frappe audit trail), unless persist is False.

	Requests nobody has authenticated pass persist=False, so a forged callback cannot grow the table, and so do
	events too frequent to keep there.
	"""
	if not ip_address:
		ip_address = getattr(frappe.local, "request_ip", None)

	details_dict = details or {}
	details_json = json.dumps(details_dict, default=str)

	# One bench serves several sites, so each line names its own. The time is UTC, whatever the site's time zone.
	structured_log = {
		"timestamp": datetime.now(UTC).isoformat(),
		"event": "sso_audit",
		"site": getattr(frappe.local, "site", None),
		"event_type": event_type,
		"status": status,
		"user": user,
		"idp_identifier": idp_identifier,
		"ip_address": ip_address,
		"details": details_dict,
	}
	level = logging.WARNING if status in ("Refused", "Error") else logging.INFO
	audit_logger.log(level, json.dumps(structured_log, default=str))

	if not persist:
		return

	# 2. Persist to Frappe SSO Identity Assignment Log DocType
	try:
		doc = frappe.get_doc(
			{
				"doctype": "SSO Identity Assignment Log",
				"timestamp": now_datetime(),
				"event_type": event_type,
				"status": status,
				"user": user,
				"idp_identifier": idp_identifier,
				"ip_address": ip_address,
				"details": details_json,
			}
		)
		# Written during sign-in as Guest and from background jobs: nobody holds a role to write it.
		doc.flags.ignore_permissions = True
		doc.insert(ignore_permissions=True)
	except Exception as e:
		try:
			frappe.log_error(title="SSO Audit Log DB Write Failure", message=str(e))
		except Exception:
			pass


def notify_administrators(subject: str, message: str) -> None:
	"""Emails the addresses in SSO Identity Settings. A mail failure must not change a sign-in's result."""
	recipients = frappe.db.get_single_value("SSO Identity Settings", "admin_notification_emails")
	recipients = [email.strip() for email in (recipients or "").split(",") if email.strip()]
	if not recipients:
		return

	try:
		# The message can carry claims from the token, and this mail is rendered as HTML.
		frappe.sendmail(recipients=recipients, subject=subject, message=escape_html(message))
	except Exception:
		frappe.log_error(title="SSO administrator notification failed")
