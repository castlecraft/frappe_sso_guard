# Copyright (c) 2026, International Committee of the Red Cross and contributors
# For license information, please see license.txt

import time

import frappe


def remove_traces_of_deleted(doctype: str, names: tuple[str, ...]) -> None:
	"""A test that had to commit its records also commits what deleting them leaves behind."""
	frappe.db.delete("Deleted Document", {"deleted_doctype": doctype, "deleted_name": ("in", names)})
	subjects = tuple(f"{doctype} {name}" for name in names)
	frappe.db.delete("Comment", {"comment_type": "Deleted", "subject": ("in", subjects)})


def delete_user(user: str, attempts: int = 10, force: bool = False) -> None:
	"""Deletes a test User, trying again while another process holds a lock on Contact.

	Deleting a User clears Contact.user, which has no index, so the update locks every Contact and
	deadlocks with any other process writing contacts on a shared development site.
	"""
	for attempt in range(1, attempts + 1):
		if not frappe.db.exists("User", user):
			return
		try:
			frappe.delete_doc("User", user, force=force, delete_permanently=True)
			# nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit -- reviewed: the user was committed for other threads to see, so its removal is committed too.
			frappe.db.commit()
			return
		except frappe.QueryDeadlockError:
			frappe.db.rollback()
			if attempt == attempts:
				raise
			time.sleep(attempt)


def remove_traces_of_deleted_users(users: tuple[str, ...]) -> None:
	# Deleting a User ends its sessions, which logs that, and deletes its Notification Settings.
	frappe.db.delete("Activity Log", {"user": ("in", users)})
	remove_traces_of_deleted("User", users)
	remove_traces_of_deleted("Notification Settings", users)
