# Copyright (c) 2026, International Committee of the Red Cross and contributors
# For license information, please see license.txt

from fnmatch import fnmatchcase

import frappe
from frappe import _
from frappe.utils import cint

from frappe_sso_guard.services.audit import log_audit_event, notify_administrators
from frappe_sso_guard.services.idp import get_provider_key
from frappe_sso_guard.services.on_behalf import forget_sign_in_tokens

ADMIN_ROLES = ("Administrator", "System Manager")
# An app names its own administrative roles here, which the guard then holds as it holds ADMIN_ROLES.
ADMIN_ROLES_HOOK = "sso_admin_roles"
LOGOUT_COMMANDS = ("logout", "web_logout", "frappe.handler.logout", "frappe.handler.web_logout")


def get_admin_roles() -> set[str]:
	return set(ADMIN_ROLES) | set(frappe.get_hooks(ADMIN_ROLES_HOOK))


def is_sso_configured() -> bool:
	"""Whether the site names its identity provider (sso_issuer). Without one nobody can sign in through it, so the
	guard holds no one to it: every check below is off until the issuer is set."""
	return bool((frappe.conf or {}).get("sso_issuer"))


def is_sso_forced() -> bool:
	conf = frappe.conf or {}
	return is_sso_configured() and int(conf.get("force_sso", 1)) == 1


def get_break_glass_user() -> str | None:
	# In the site config: naming an account lets it sign in around the identity provider, so doing it
	# takes shell access, which a System Manager does not have.
	return (frappe.conf or {}).get("sso_break_glass_user")


def is_break_glass_user(user: str | None) -> bool:
	return bool(user) and user == get_break_glass_user()


def may_use_password(user: str) -> bool:
	"""sso_password_users, for development and test sites: the accounts that may sign in with a password while
	force_sso is 0, an administrative role included, such as demo accounts. In the site config, so that only shell
	access opens it."""
	patterns = (frappe.conf or {}).get("sso_password_users") or []
	if isinstance(patterns, str):
		# Set without --parse: one pattern, not one per character, of which "*" would match everyone.
		patterns = [patterns]
	return any(fnmatchcase(user.lower(), str(pattern).lower()) for pattern in patterns)


def is_impersonation_allowed() -> bool:
	# In the site config, as the break-glass account: allowing it takes shell access.
	return cint((frappe.conf or {}).get("sso_allow_impersonation")) == 1


def holds_admin_role(user: str) -> bool:
	return bool(set(frappe.get_roles(user)) & get_admin_roles())


def is_bound_to_identity_provider(user: str) -> bool:
	provider = get_provider_key()
	return bool(
		provider
		and frappe.db.exists(
			"User Social Login", {"parent": user, "parenttype": "User", "provider": provider}
		)
	)


def is_web_request() -> bool:
	# A login runs inside HTTPRequest(), which sets request_ip first and http_request only once it
	# returns, so http_request alone misses it. bench browse has a request object but neither of these.
	return bool(getattr(frappe.local, "http_request", None) or getattr(frappe.local, "request_ip", None))


def log_logout(login_manager):
	"""on_logout hook: Frappe runs it when someone logs out, never when a session expires or is cleared."""
	user = frappe.session.user
	if user == "Guest" or not is_sso_configured():
		return
	log_audit_event(event_type="Logout", status="Success", user=user)


def forget_on_behalf_tokens() -> None:
	"""on_logout hook: the tokens kept for calls on the person's behalf go with their session."""
	if is_own_logout():
		forget_sign_in_tokens()


def is_own_logout() -> bool:
	"""Whether the session running is logging itself out."""
	# User.save also runs on_logout, naming no one, when an administrator disables or deletes somebody
	# else, in the administrator's own session. API v2 sets no cmd, so the method comes from the path there.
	request = getattr(frappe.local, "request", None)
	if not request:
		return False
	return (frappe.form_dict.get("cmd") or request.path.rpartition("/")[2]) in LOGOUT_COMMANDS


def _refuse(event_type: str, user: str, details: dict, subject: str, message: str, refusal: str) -> None:
	"""Logs and reports a refusal, keeps that record, then refuses the request."""
	log_audit_event(event_type=event_type, status="Refused", user=user, details=details)
	notify_administrators(subject, message)
	if not frappe.in_test:
		# nosemgrep: frappe-semgrep-rules.rules.frappe-manual-commit -- reviewed: the refusal below rolls the request back, which would lose the record of it.
		frappe.db.commit()
	frappe.throw(refusal, exc=frappe.PermissionError)


def enforce_session_guard(login_manager):
	"""Minimal session guard:

	- Guest: Always allowed.
	- No identity provider configured (no sso_issuer): Allowed, as without the app.
	- CLI (bench browse): no web request -> Allowed, logged and notified.
	- Authorized OIDC Callback: frappe.flags.oidc_session_authorized -> Allowed.
	- When force_sso == 1: Blocks every other web session but the break-glass account's, whichever
	  path opened it: password, email link, reset key or invitation.
	- When force_sso == 0: The same for a User bound to the identity provider or holding an
	  administrative role, so that a site that also serves people the provider does not know leaves
	  its staff and administrators no way around it. An account sso_password_users names is let through
	  all the same, unless it is bound to the identity provider: development and test sites' demo accounts.
	"""
	user = login_manager.user

	if user == "Guest" or not is_sso_configured():
		return

	# CLI bypass (bench browse)
	if not is_web_request():
		log_audit_event(
			event_type="Admin CLI Bypass",
			status="Warning",
			user=user,
			details={"reason": "A session opened from the server"},
		)
		notify_administrators(
			_("Single sign-on: {0} signed in from the server").format(user),
			_("{0} opened a session from the server, without the identity provider.").format(user),
		)
		return

	# Authorized by our OIDC callback
	if getattr(frappe.flags, "oidc_session_authorized", False):
		return

	# Allowed by sso_allow_impersonation and logged by impersonate below
	if getattr(frappe.flags, "sso_impersonation_authorized", False):
		return

	if not is_sso_forced() and not is_bound_to_identity_provider(user):
		if not holds_admin_role(user):
			return
		if may_use_password(user) and not is_break_glass_user(user):
			# Logged, not mailed: on a test site the demo accounts sign in all day.
			log_audit_event(
				event_type="Password Sign-In Allowed",
				status="Warning",
				user=user,
				details={"reason": "Named in sso_password_users"},
			)
			return

	if is_break_glass_user(user):
		log_audit_event(event_type="Break-Glass Login", status="Warning", user=user)
		notify_administrators(
			_("Single sign-on: break-glass sign-in by {0}").format(user),
			_("{0} signed in without the identity provider.").format(user),
		)
		return

	_refuse(
		event_type="Session Refused",
		user=user,
		details={"reason": "A web session the identity provider did not open"},
		subject=_("Single sign-on refused for {0}").format(user),
		message=_("{0} tried to open a session without the identity provider.").format(user),
		refusal=_(
			"Single Sign-On is strictly enforced on this site. Please sign in through the identity provider."
		),
	)


@frappe.whitelist(methods=["POST"])
def impersonate(user: str, reason: str):
	"""Replaces Frappe's impersonate: a session as someone else is one the identity provider did not open.

	It refuses before Frappe's method runs, which logs the impersonation as done and alerts the user
	before the on_login guard refuses it. Administrator included, whatever force_sso says, unless the
	site config sets sso_allow_impersonation.
	"""
	from frappe.core.doctype.user.user import impersonate as frappe_impersonate

	if not is_sso_configured():
		return frappe_impersonate(user, reason)

	impersonator = frappe.session.user
	if is_impersonation_allowed():
		# Frappe checks the permission, logs it and alerts the user; the flag lets on_login through.
		frappe.flags.sso_impersonation_authorized = True
		try:
			frappe_impersonate(user, reason)
		finally:
			frappe.flags.sso_impersonation_authorized = False

		log_audit_event(
			event_type="Impersonation Allowed",
			status="Warning",
			user=impersonator,
			details={"impersonated_user": user, "reason": reason},
		)
		notify_administrators(
			_("Single sign-on: {0} impersonates {1}").format(impersonator, user),
			_("{0} opened a session as {1}, allowed by sso_allow_impersonation. Reason given: {2}").format(
				impersonator, user, reason
			),
		)
		return

	_refuse(
		event_type="Impersonation Refused",
		user=impersonator,
		details={"impersonated_user": user, "reason": reason},
		subject=_("Single sign-on: impersonation refused for {0}").format(impersonator),
		message=_("{0} tried to impersonate {1}.").format(impersonator, user),
		refusal=_(
			"Impersonation is not allowed on this site: every session is opened by the identity provider."
		),
	)
