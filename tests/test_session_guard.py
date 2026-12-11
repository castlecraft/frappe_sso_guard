# Copyright (c) 2026, International Committee of the Red Cross and contributors
# For license information, please see license.txt

from unittest.mock import MagicMock

import frappe
import pytest

from frappe_sso_guard.guard import session_guard
from frappe_sso_guard.guard.session_guard import enforce_session_guard, is_web_request

pytestmark = [pytest.mark.unit, pytest.mark.security]

BREAK_GLASS = "break.glass@example.com"


@pytest.fixture(autouse=True)
def audit(mocker):
	"""Stands in for the audit calls, which have their own tests and read the site's time zone."""
	log = mocker.patch.object(session_guard, "log_audit_event")
	notify = mocker.patch.object(session_guard, "notify_administrators")
	return MagicMock(log=log, notify=notify)


@pytest.fixture(autouse=True)
def break_glass_setting(mock_frappe):
	mock_frappe.conf["sso_break_glass_user"] = BREAK_GLASS
	mock_frappe.db.get_single_value.return_value = "test_provider"
	mock_frappe.db.exists.return_value = False
	mock_frappe.get_roles.return_value = ["Guest", "Desk User"]


def login_as(user="sso.user@example.com"):
	return MagicMock(user=user)


def test_guest_is_allowed(mock_frappe):
	mock_frappe.conf["force_sso"] = 1
	enforce_session_guard(login_as("Guest"))


@pytest.mark.parametrize("force_sso", [0, 1])
def test_a_site_without_an_issuer_holds_no_one_to_sso(mock_frappe, audit, force_sso):
	"""No identity provider to sign in through: an administrator signs in by password, nothing is forced."""
	mock_frappe.conf.pop("sso_issuer")
	mock_frappe.conf["force_sso"] = force_sso
	mock_frappe.conf["sso_break_glass_user"] = None
	mock_frappe.get_roles.return_value = ["Administrator", "System Manager"]

	enforce_session_guard(login_as("Administrator"))

	assert not session_guard.is_sso_forced()
	audit.log.assert_not_called()


def test_without_a_request_is_allowed_logged_and_notified(mock_frappe, audit):
	mock_frappe.conf["force_sso"] = 1
	mock_frappe.local.http_request = None

	enforce_session_guard(login_as("Administrator"))

	assert audit.log.call_args.kwargs["event_type"] == "Admin CLI Bypass"
	assert audit.log.call_args.kwargs["user"] == "Administrator"
	audit.notify.assert_called_once()


def test_login_authorized_by_the_callback_is_allowed(mock_frappe):
	mock_frappe.conf["force_sso"] = 1
	mock_frappe.flags.oidc_session_authorized = True
	enforce_session_guard(login_as())


def test_other_web_login_is_refused_when_sso_is_forced(mock_frappe):
	mock_frappe.conf["force_sso"] = 1
	with pytest.raises(frappe.PermissionError):
		enforce_session_guard(login_as())


def test_login_inside_http_request_is_refused_when_sso_is_forced(mock_frappe):
	"""A login runs before http_request is assigned, with only request_ip set."""
	mock_frappe.conf["force_sso"] = 1
	mock_frappe.local.http_request = None
	mock_frappe.local.request_ip = "192.0.2.1"
	with pytest.raises(frappe.PermissionError):
		enforce_session_guard(login_as())


def test_sso_is_forced_when_the_setting_is_absent(mock_frappe):
	with pytest.raises(frappe.PermissionError):
		enforce_session_guard(login_as())


@pytest.mark.parametrize("value", [0, "0"])
def test_other_web_login_is_allowed_when_sso_is_not_forced(mock_frappe, value):
	mock_frappe.conf["force_sso"] = value
	enforce_session_guard(login_as())


def test_bound_user_is_refused_even_when_sso_is_not_forced(mock_frappe):
	mock_frappe.conf["force_sso"] = 0
	mock_frappe.db.exists.return_value = True
	with pytest.raises(frappe.PermissionError):
		enforce_session_guard(login_as())


APP_ADMIN_ROLE = "App Administrator"


@pytest.mark.parametrize("role", ["System Manager", "Administrator", APP_ADMIN_ROLE])
def test_admin_role_is_refused_even_when_sso_is_not_forced(mock_frappe, role):
	"""Frappe's administrative roles, and one an app names under the sso_admin_roles hook."""
	mock_frappe.conf["force_sso"] = 0
	mock_frappe.get_hooks.return_value = [APP_ADMIN_ROLE]
	mock_frappe.get_roles.return_value = ["Desk User", role]
	with pytest.raises(frappe.PermissionError):
		enforce_session_guard(login_as())


def test_a_role_no_app_names_as_administrative_is_let_through_when_sso_is_not_forced(mock_frappe):
	mock_frappe.conf["force_sso"] = 0
	mock_frappe.get_hooks.return_value = []
	mock_frappe.get_roles.return_value = ["Desk User", APP_ADMIN_ROLE]
	enforce_session_guard(login_as())


def test_break_glass_account_is_allowed_when_sso_is_not_forced_though_an_administrator(mock_frappe, audit):
	mock_frappe.conf["force_sso"] = 0
	mock_frappe.get_roles.return_value = ["System Manager"]

	enforce_session_guard(login_as(BREAK_GLASS))

	assert audit.log.call_args.kwargs["event_type"] == "Break-Glass Login"


DEMO_MANAGER = "data.manager.afg.1@example.org"


def password_users(mock_frappe, value, force_sso=0):
	"""A demo Data Manager, and the site config naming value in sso_password_users."""
	mock_frappe.conf["force_sso"] = force_sso
	mock_frappe.conf["sso_password_users"] = value
	mock_frappe.get_hooks.return_value = [APP_ADMIN_ROLE]
	mock_frappe.get_roles.return_value = ["Desk User", APP_ADMIN_ROLE]


@pytest.mark.parametrize("value", [["*@example.org"], ["DATA.MANAGER.*@EXAMPLE.ORG"], "*@example.org"])
def test_an_administrator_named_in_sso_password_users_signs_in_by_password(mock_frappe, audit, value):
	"""A list from set-config --parse, a pattern in another case, or one pattern set without --parse."""
	password_users(mock_frappe, value)

	enforce_session_guard(login_as(DEMO_MANAGER))

	assert audit.log.call_args.kwargs["event_type"] == "Password Sign-In Allowed"
	assert audit.log.call_args.kwargs["status"] == "Warning"
	audit.notify.assert_not_called()


@pytest.mark.parametrize(
	"value",
	[
		["*@icrc.org"],
		[],
		None,
		# Set without --parse: the text of a list is one pattern, which matches nobody, never one per character
		'["*@example.org"]',
	],
)
def test_an_administrator_sso_password_users_does_not_name_is_refused(mock_frappe, value):
	password_users(mock_frappe, value)
	with pytest.raises(frappe.PermissionError):
		enforce_session_guard(login_as(DEMO_MANAGER))


def test_sso_password_users_does_not_apply_when_sso_is_forced(mock_frappe):
	password_users(mock_frappe, ["*@example.org"], force_sso=1)
	with pytest.raises(frappe.PermissionError):
		enforce_session_guard(login_as(DEMO_MANAGER))


def test_sso_password_users_does_not_let_in_an_account_bound_to_the_identity_provider(mock_frappe):
	password_users(mock_frappe, ["*@example.org"])
	mock_frappe.db.exists.return_value = True
	with pytest.raises(frappe.PermissionError):
		enforce_session_guard(login_as(DEMO_MANAGER))


def test_the_break_glass_account_stays_break_glass_when_sso_password_users_names_it(mock_frappe, audit):
	password_users(mock_frappe, ["*@example.com"])

	enforce_session_guard(login_as(BREAK_GLASS))

	assert audit.log.call_args.kwargs["event_type"] == "Break-Glass Login"
	audit.notify.assert_called_once()


def test_refusal_is_logged_notified_and_committed_before_the_rollback(mock_frappe, audit):
	mock_frappe.conf["force_sso"] = 1
	mock_frappe.in_test = False

	with pytest.raises(frappe.PermissionError):
		enforce_session_guard(login_as())

	assert audit.log.call_args.kwargs["event_type"] == "Session Refused"
	audit.notify.assert_called_once()
	mock_frappe.db.commit.assert_called_once()


def test_break_glass_account_is_allowed_logged_and_notified(mock_frappe, audit):
	mock_frappe.conf["force_sso"] = 1

	enforce_session_guard(login_as(BREAK_GLASS))

	assert audit.log.call_args.kwargs["event_type"] == "Break-Glass Login"
	audit.notify.assert_called_once()


def test_no_break_glass_account_set_allows_nobody(mock_frappe):
	mock_frappe.conf["force_sso"] = 1
	del mock_frappe.conf["sso_break_glass_user"]
	with pytest.raises(frappe.PermissionError):
		enforce_session_guard(login_as("Administrator"))


@pytest.mark.parametrize(
	"http_request, request_ip, expected",
	[(None, None, False), (None, "192.0.2.1", True), (MagicMock(), None, True)],
)
def test_is_web_request(mock_frappe, http_request, request_ip, expected):
	mock_frappe.local.http_request = http_request
	mock_frappe.local.request_ip = request_ip
	assert is_web_request() is expected
