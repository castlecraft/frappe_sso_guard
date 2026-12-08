# Copyright (c) 2026, International Committee of the Red Cross and contributors
# For license information, please see license.txt

import json
import logging
from datetime import UTC, datetime
from typing import Any

import frappe
from frappe.utils import logger as frappe_logger
from frappe.utils import now_datetime
from frappe.utils.data import escape_html

LOGGER_NAME = "frappe_sso_guard"


def get_audit_logger() -> logging.Logger:
	"""frappe.logger, held at INFO: Frappe's own level, ERROR in production, would drop Login Success and every
	other event the SOC must get. FRAPPE_STREAM_LOGGING and FRAPPE_LOG_FORMAT choose where and how it writes."""
	logger = frappe.logger(LOGGER_NAME)
	logger.setLevel(logging.INFO)
	return logger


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

	1. the frappe_sso_guard logger, for the SOC;
	2. SSO Identity Assignment Log DocType (in-Frappe audit trail), unless persist is False.

	Requests nobody has authenticated pass persist=False, so a forged callback cannot grow the table, and so do
	events too frequent to keep there.
	"""
	if not ip_address:
		ip_address = getattr(frappe.local, "request_ip", None)

	details_dict = details or {}
	details_json = json.dumps(details_dict, default=str)

	fields = {
		"event": "sso_audit",
		"event_type": event_type,
		"status": status,
		"user": user,
		"idp_identifier": idp_identifier,
		"ip_address": ip_address,
		"details": details_dict,
	}
	level = logging.WARNING if status in ("Refused", "Error") else logging.INFO
	try:
		if getattr(frappe_logger, "json_logging", False):
			# FRAPPE_LOG_FORMAT=json, Frappe 16.64 and later: the line gets the time in UTC and the site, and the
			# fields at its top level.
			get_audit_logger().log(level, event_type, extra=fields)
		else:
			# One bench serves several sites, so the line names its own, and its time is UTC whatever the site's.
			line = {
				"timestamp": datetime.now(UTC).isoformat(),
				"site": getattr(frappe.local, "site", None),
				**fields,
			}
			get_audit_logger().log(level, json.dumps(line, default=str))
	except Exception:
		# Such as a log file that cannot be opened: the sign-in goes on, and the Error Log shows it.
		try:
			frappe.log_error(title="SSO audit logger failure")
		except Exception:
			pass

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
