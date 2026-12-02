# Copyright (c) 2026, International Committee of the Red Cross and contributors
# For license information, please see license.txt

import time
import traceback
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from urllib.parse import urlparse

import frappe
import requests
from frappe.tests import IntegrationTestCase
from frappe.tests.test_api import make_request

from frappe_sso_guard.services import service_calls
from frappe_sso_guard.services.idp import SSONotConfiguredError, TokenRequestError
from frappe_sso_guard.services.service_calls import (
	EXPIRY_MARGIN_SECONDS,
	call_instance,
	get_service_token,
)
from frappe_sso_guard.tests.utils import SERVICE_AUDIENCE, SERVICE_ISSUER, WHOAMI, ServiceAccountSite

TOKEN_ENDPOINT = SERVICE_ISSUER + "/protocol/openid-connect/token"
CLIENT_ID = "calling-instance"
CLIENT_SECRET = "synthetic-test-secret-value"
PEER_URL = "https://peer.example.org"


def _reply(status_code: int, body=None) -> MagicMock:
	response = MagicMock(status_code=status_code)
	response.json.return_value = body
	return response


class IdentityProvider:
	"""Answers the client credentials grant, numbering the tokens so that a test can tell them apart."""

	def __init__(self, lifetime: int = 300):
		self.lifetime = lifetime
		self.requests: list[dict] = []

	def post(self, url, data=None, timeout=None):
		self.requests.append({"url": url, "data": data, "timeout": timeout})
		return _reply(200, {"access_token": self.issue(data), "expires_in": self.lifetime})

	def issue(self, data: dict) -> str:
		return f"token-{len(self.requests)}"


class CallingInstance:
	"""For an IntegrationTestCase: this site set up to call others, with the token endpoint mocked."""

	def set_up_caller(self, idp: IdentityProvider, **config):
		self.idp = idp
		self.idp_type = "Keycloak"
		self.enterContext(
			patch.dict(
				frappe.conf,
				{
					"sso_issuer": SERVICE_ISSUER,
					"sso_service_client_id": CLIENT_ID,
					"sso_service_client_secret": CLIENT_SECRET,
					**config,
				},
			)
		)
		self.enterContext(
			patch.object(
				service_calls, "get_openid_configuration", return_value={"token_endpoint": TOKEN_ENDPOINT}
			)
		)
		self.enterContext(patch.object(service_calls, "get_idp_type", side_effect=lambda: self.idp_type))
		self.enterContext(patch.object(service_calls.requests, "post", side_effect=idp.post))
		self.forget_tokens()
		self.addCleanup(self.forget_tokens)

	def forget_tokens(self):
		for audience in (SERVICE_AUDIENCE, "another-api", "api://peer", "api://peer/.default"):
			frappe.cache.delete_value(service_calls.get_token_cache_key(SERVICE_ISSUER, CLIENT_ID, audience))


class TestServiceCalls(CallingInstance, IntegrationTestCase):
	"""This instance's side of a call to another: the token it gets, keeps and sends."""

	def setUp(self):
		self.set_up_caller(IdentityProvider())
		self.sent = []
		self.replies = []
		self.enterContext(patch.object(service_calls.requests, "request", side_effect=self._send))

	def _send(self, method, url, **kwargs):
		self.sent.append({"method": method, "url": url, **kwargs})
		return self.replies.pop(0) if self.replies else _reply(200, {"message": "ok"})

	def test_token_comes_from_the_pinned_issuers_token_endpoint_by_client_credentials(self):
		self.assertEqual(get_service_token(SERVICE_AUDIENCE), "token-1")
		request = self.idp.requests[0]
		self.assertEqual(request["url"], TOKEN_ENDPOINT)
		self.assertEqual(
			request["data"],
			{
				"grant_type": "client_credentials",
				"client_id": CLIENT_ID,
				"client_secret": CLIENT_SECRET,
				"scope": SERVICE_AUDIENCE,
			},
		)
		self.assertTrue(request["timeout"])

	def test_entra_asks_for_the_default_scope_of_the_audience(self):
		self.idp_type = "Entra ID"
		get_service_token("api://peer")
		get_service_token("api://peer/.default")
		self.assertEqual(
			[request["data"]["scope"] for request in self.idp.requests],
			["api://peer/.default", "api://peer/.default"],
		)

	def test_token_is_kept_for_the_site_until_shortly_before_it_expires(self):
		with patch.object(frappe.cache, "set_value", wraps=frappe.cache.set_value) as set_value:
			self.assertEqual(get_service_token(SERVICE_AUDIENCE), "token-1")
		self.assertEqual(get_service_token(SERVICE_AUDIENCE), "token-1")
		self.assertEqual(len(self.idp.requests), 1)
		self.assertEqual(set_value.call_args.kwargs["expires_in_sec"], 300 - EXPIRY_MARGIN_SECONDS)

	def test_a_token_gone_from_redis_is_not_read_from_the_request_copy(self):
		self.assertEqual(get_service_token(SERVICE_AUDIENCE), "token-1")
		# As when Redis drops it at expiry: Frappe's request-local copy of the value stays behind.
		key = frappe.cache.make_key(
			service_calls.get_token_cache_key(SERVICE_ISSUER, CLIENT_ID, SERVICE_AUDIENCE)
		)
		frappe.cache.delete(key)
		self.assertEqual(get_service_token(SERVICE_AUDIENCE), "token-2")

	def test_a_token_is_kept_for_its_issuer_only(self):
		self.assertEqual(get_service_token(SERVICE_AUDIENCE), "token-1")
		with patch.dict(frappe.conf, {"sso_issuer": SERVICE_ISSUER + "-other"}):
			self.assertEqual(get_service_token(SERVICE_AUDIENCE), "token-2")
			frappe.cache.delete_value(
				service_calls.get_token_cache_key(SERVICE_ISSUER + "-other", CLIENT_ID, SERVICE_AUDIENCE)
			)
		with patch.dict(frappe.conf, {"sso_issuer": None}), self.assertRaises(SSONotConfiguredError):
			get_service_token(SERVICE_AUDIENCE)

	def test_each_audience_has_its_own_token(self):
		self.assertEqual(get_service_token(SERVICE_AUDIENCE), "token-1")
		self.assertEqual(get_service_token("another-api"), "token-2")
		self.assertEqual(get_service_token(SERVICE_AUDIENCE), "token-1")

	def test_a_token_too_close_to_its_expiry_is_not_kept(self):
		self.idp.lifetime = EXPIRY_MARGIN_SECONDS
		get_service_token(SERVICE_AUDIENCE)
		get_service_token(SERVICE_AUDIENCE)
		self.assertEqual(len(self.idp.requests), 2)

	def test_missing_configuration_is_refused_before_any_request(self):
		for config in (
			{"sso_service_client_id": None},
			{"sso_service_client_secret": ""},
			{"sso_issuer": None},
		):
			with self.subTest(config=config), patch.dict(frappe.conf, config):
				with self.assertRaises(SSONotConfiguredError):
					get_service_token(SERVICE_AUDIENCE)
		with self.assertRaises(SSONotConfiguredError):
			get_service_token("")
		self.assertEqual(self.idp.requests, [])

	def test_a_failed_token_request_names_neither_the_secret_nor_a_token(self):
		for reply in (
			requests.ConnectionError(f"{TOKEN_ENDPOINT} {CLIENT_SECRET}"),
			_reply(401, {"error": "invalid_client"}),
			_reply(200, {"token_type": "Bearer"}),
			_reply(200, ["not", "an", "object"]),
		):
			with self.subTest(reply=reply), patch.object(service_calls.requests, "post", side_effect=[reply]):
				with self.assertRaises(TokenRequestError) as refused:
					get_service_token(SERVICE_AUDIENCE)
				self.assertNotIn(CLIENT_SECRET, str(refused.exception))
				# Nor in a logged traceback, which would print a chained cause.
				self.assertNotIn(CLIENT_SECRET, "".join(traceback.format_exception(refused.exception)))

	def test_an_unusable_discovery_document_is_a_token_request_error(self):
		for failure in (
			ValueError("The discovery document names another issuer than the pinned one"),
			requests.ConnectionError("unreachable"),
		):
			with self.subTest(failure=failure):
				with patch.object(service_calls, "get_openid_configuration", side_effect=failure):
					with self.assertRaises(TokenRequestError):
						get_service_token(SERVICE_AUDIENCE)
		self.assertEqual(self.idp.requests, [])

	def test_call_carries_the_token_and_keeps_the_callers_own_headers(self):
		reply = call_instance(
			"POST", f"{PEER_URL}/api/method/ping", SERVICE_AUDIENCE, headers={"X-Test": "1"}, json={"a": 1}
		)
		self.assertEqual(reply.status_code, 200)
		sent = self.sent[0]
		self.assertEqual(sent["headers"], {"X-Test": "1", "Authorization": "Bearer token-1"})
		self.assertEqual(sent["json"], {"a": 1})
		self.assertEqual(sent["timeout"], service_calls.CALL_TIMEOUT_SECONDS)

	def test_call_takes_no_request_argument_that_could_replace_its_token(self):
		with self.assertRaises(TypeError):
			call_instance("GET", PEER_URL + WHOAMI, SERVICE_AUDIENCE, auth=("user", "password"))
		self.assertEqual(self.sent, [])

	def test_a_refused_token_is_replaced_once(self):
		self.replies = [_reply(401), _reply(200)]
		reply = call_instance("GET", PEER_URL + WHOAMI, SERVICE_AUDIENCE)
		self.assertEqual(reply.status_code, 200)
		self.assertEqual(
			[sent["headers"]["Authorization"] for sent in self.sent], ["Bearer token-1", "Bearer token-2"]
		)
		# The new token is the one kept.
		self.assertEqual(get_service_token(SERVICE_AUDIENCE), "token-2")

	def test_a_second_refusal_is_returned_without_trying_again(self):
		self.replies = [_reply(401), _reply(401)]
		self.assertEqual(call_instance("GET", PEER_URL + WHOAMI, SERVICE_AUDIENCE).status_code, 401)
		self.assertEqual(len(self.sent), 2)
		self.assertEqual(len(self.idp.requests), 2)

	def test_other_failures_are_not_retried(self):
		for status in (403, 404, 500):
			with self.subTest(status=status):
				self.sent.clear()
				self.replies = [_reply(status)]
				self.assertEqual(
					call_instance("GET", PEER_URL + WHOAMI, SERVICE_AUDIENCE).status_code, status
				)
				self.assertEqual(len(self.sent), 1)


class SigningIdentityProvider(IdentityProvider):
	"""Issues tokens signed with the test's key, for the audience requested, as Keycloak or Entra ID would."""

	def __init__(self, testcase: ServiceAccountSite, idp_type: str = "Keycloak", lifetime: int = 300):
		super().__init__(lifetime)
		self.testcase = testcase
		self.idp_type = idp_type

	def issue(self, data: dict) -> str:
		audience = data["scope"].removesuffix(service_calls.ENTRA_SCOPE_SUFFIX)
		claims_for = (
			self.testcase.entra_claims if self.idp_type == "Entra ID" else self.testcase.keycloak_claims
		)
		now = int(time.time())
		return self.testcase.sign(claims_for(aud=audience, iat=now, exp=now + self.lifetime))


class TestServiceCallsThroughThisSite(ServiceAccountSite, CallingInstance, IntegrationTestCase):
	"""This site calls itself as if it were another instance: the caller's helper and the called side's
	check meet over the real request pipeline, with only the identity provider standing in.

	A real call between two instances with a real Keycloak is in test_two_instances.
	"""

	def setUp(self):
		super().setUp()
		self.issuer = SigningIdentityProvider(self)
		self.set_up_caller(self.issuer)
		self.enterContext(
			patch.object(service_calls.requests, "request", side_effect=self._through_this_site)
		)
		self.calls = 0

	def _through_this_site(self, method, url, headers=None, timeout=None, **kwargs):
		self.calls += 1
		parts = urlparse(url)
		path = f"{parts.path}?{parts.query}" if parts.query else parts.path
		reply = make_request(
			target=getattr(self.client, method.lower()),
			args=(path,),
			kwargs={"headers": headers, "buffered": True},
			site=frappe.local.site,
		)
		return SimpleNamespace(status_code=reply.status_code, json=lambda: reply.json)

	def test_the_called_side_sees_the_mapped_user(self):
		reply = call_instance("GET", PEER_URL + WHOAMI, SERVICE_AUDIENCE)
		self.assertEqual(reply.status_code, 200)
		self.assertEqual(reply.json()["message"], self.email)
		self.assertEqual((self.calls, len(self.issuer.requests)), (1, 1))

	def test_a_token_for_another_audience_is_refused(self):
		reply = call_instance("GET", PEER_URL + WHOAMI, "another-api")
		self.assertEqual(reply.status_code, 401)
		self.assertEqual((self.calls, len(self.issuer.requests)), (2, 2))

	def test_an_expired_token_is_refused_and_replaced(self):
		expired = self.sign(self.keycloak_claims(iat=int(time.time()) - 3600, exp=int(time.time()) - 600))
		frappe.cache.set_value(
			service_calls.get_token_cache_key(SERVICE_ISSUER, CLIENT_ID, SERVICE_AUDIENCE), expired
		)
		reply = call_instance("GET", PEER_URL + WHOAMI, SERVICE_AUDIENCE)
		self.assertEqual(reply.status_code, 200)
		self.assertEqual(reply.json()["message"], self.email)
		self.assertEqual((self.calls, len(self.issuer.requests)), (2, 1))

	def test_entra_id_end_to_end(self):
		self.use_idp_type("Entra ID")
		self.idp_type = "Entra ID"
		self.issuer.idp_type = "Entra ID"
		reply = call_instance("GET", PEER_URL + WHOAMI, SERVICE_AUDIENCE)
		self.assertEqual(reply.status_code, 200)
		self.assertEqual(reply.json()["message"], self.email)
		self.assertEqual(self.issuer.requests[0]["data"]["scope"], f"{SERVICE_AUDIENCE}/.default")
