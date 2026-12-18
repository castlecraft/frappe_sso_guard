# 04 - Local Development with Keycloak

This guide runs the app against a real Keycloak in [icrc-frappe-devcontainer-template](https://github.com/icrc/icrc-frappe-devcontainer-template), which ships one. Nothing in the template changes: its `frappe` realm stays as it is, and the app adds a realm of its own.

**What was run, and what was not.** In the template's own Compose stack, on Frappe 16.35.0, the version it pins, with its Keycloak image at 26.8.1, the steps in section 2 and a sign-in in a real browser work, and the app's whole suite passes, `test_keycloak.py` and the two-instance test in section 4 included. There the called instance was a second site, `peer.localhost`, served on port 8001 in the bench's container, with a database of its own. That stack ran with three local changes for its host: other host ports, a registry named on two images, and public DNS servers for the `frappe` service. The test below also passes against 26.8.1 and 26.6.0 run from Keycloak's zip, and against 26.8.2, with the two-instance test, on a Frappe 16.52.0 bench. Keycloak 26.8.3, the template's version now, has not been run. Entra ID has no local equivalent and is tested only against a mock.

---

## 1. The address of the issuer

Keycloak names its issuer after the address it is called on, and the template gives it two:

| Who calls | Address | Issuer Keycloak reports |
|---|---|---|
| The browser, on the host | `http://localhost:8080` | `http://localhost:8080/realms/...` |
| The bench, in its container | `http://keycloak:8080` | `http://keycloak:8080/realms/...` |

The app pins one issuer and refuses any other, as it must. So the bench has to call Keycloak by the browser's address, and [`dev/keycloak/forward.py`](../dev/keycloak/forward.py) makes `localhost:8080` reach `keycloak:8080` inside the bench's container. Setting the realm's `frontendUrl` does not solve this: it moves the token and key endpoints to `localhost` too, where the bench cannot reach them.

Production has one address for everyone and needs none of this.

## 2. In the dev container

Add the app to `development/apps.json`, and fetch it with `./get-apps.sh`. A site without `sso_issuer` keeps its password logins: the guard holds no one to the identity provider until the issuer is set. Set `force_sso` to `0` before setting the issuer if the site is to keep them after: without the key the app treats the site as forced, and the next migrate turns the email link off, turns sign-ups off and expires pending invitations.

```bash
bench --site dev.localhost set-config force_sso 0
bench --site dev.localhost install-app frappe_sso_guard
```

Leave the forwarder running in a terminal of its own:

```bash
cd /workspace/development/frappe-bench
python apps/frappe_sso_guard/dev/keycloak/forward.py
```

Then, in another:

```bash
cd /workspace/development/frappe-bench
export KEYCLOAK_PASSWORD="$(grep '^KEYCLOAK_PASSWORD=' /workspace/.devcontainer/.env | cut -d= -f2-)"
bench --site dev.localhost execute frappe_sso_guard.commands.setup_keycloak
```

`setup_keycloak` works only in developer mode. It:

- creates the `frappe-sso-guard` realm from [`dev/keycloak/realm.json`](../dev/keycloak/realm.json), replacing it if it exists, with new secrets and a new password, which it prints;
- creates the Social Login Key `keycloak_local` and selects it in **SSO Identity Settings**;
- sets `sso_issuer`, `sso_directory_client_id` and `sso_directory_client_secret` in the site config.

Open `http://dev.localhost:8000/login` and use **Login with keycloak_local**, or set `force_sso` to `1` to be sent straight there.

**Frappe's web processes keep the site config for 60 seconds.** A change to `force_sso` or `sso_issuer` can take that long to apply on a running server, and this holds in production too.

## 3. The people in the realm

| Username | Purpose |
|---|---|
| `sso.active` | Signs in |
| `sso.disabled` | Keycloak refuses them |
| `sso.unverified` | Their email is not verified: the app refuses to bind them to an existing account |
| `sso.leaver` | Disable or delete them in Keycloak, then run a reconciliation |

`sso.active` is in the group `/ucm/caseworkers`, and the others are in none. To try [Team Membership](02-configuration-and-deployment.md#12-team-membership), set **Identity Provider Group** on a UCM Team to that path and turn the setting on.

The realm also holds `frappe-sso-guard-directory`, a service account with only `view-users`, which reconciliation uses. It has the `kc-admin-api` client scope, which the Admin REST API requires from Keycloak 26.8.2; an older Keycloak ignores the scope's name on import.

## 4. The test

[`frappe_sso_guard/tests/test_keycloak.py`](../frappe_sso_guard/tests/test_keycloak.py) goes through Keycloak's real pages: sign-in, refusals, a replayed callback, logout and reconciliation, and a sign-in whose token Keycloak then exchanges for one issued for another instance, until logout. It creates and deletes its own realm, and leaves your `frappe-sso-guard` realm alone.

```bash
bench --site dev.localhost set-config allow_tests true
bench --site dev.localhost run-tests --app frappe_sso_guard --module frappe_sso_guard.tests.test_keycloak
```

The **Full Server Tests** pull-request job starts a disposable Keycloak 26.8.2, the template's version, with a generated admin password. It exercises the client-credentials exchange and checks that Frappe returns the mapped service user. The UCM team test additionally requires UCM on the test site.

For a local run, set `KEYCLOAK_PASSWORD` and point `KEYCLOAK_URL` at the test server (default `http://localhost:8080`). Without a password the class skips. Once you supply one, an unreachable Keycloak fails the run.

### Two instances

[`frappe_sso_guard/tests/test_two_instances.py`](../frappe_sso_guard/tests/test_two_instances.py) has one site call another over HTTP with a real Keycloak token: the called site sees the mapped user, a token for another audience is refused, and an expired one is refused and replaced. It then calls on behalf of a person signed in to the calling site, by Keycloak's standard token exchange: the called site sees the person's own account, a person with no account bound there is refused, a sign-in token about to expire is renewed first, a person whose Keycloak session has ended must sign in again, and work outside the person's session cannot call as them. It creates and deletes its own realm, `frappe-sso-guard-peer`, and takes about a minute and a half, as an expired token is refused only once the 60 seconds allowed for clock skew have passed.

The called site has its own database and its own server. In the dev container, where both sites reach Keycloak at `keycloak:8080`, so no forwarder is needed:

```bash
bash development/create-site.sh peer.localhost
bench --site peer.localhost set-config sso_issuer http://keycloak:8080/realms/frappe-sso-guard-peer
bench --site peer.localhost set-config sso_service_token_audience frappe-peer-instance
bench --site peer.localhost set-config sso_provider_key frappe-sso-guard-peer
bench --site peer.localhost set-config sso_user_token_clients '["frappe-calling-instance-people"]' --parse
bench --site peer.localhost serve --port 8001 --noreload &

KEYCLOAK_URL=http://keycloak:8080 KEYCLOAK_PASSWORD="<Keycloak's admin password>" \
SSO_PEER_SITE=peer.localhost SSO_PEER_URL=http://127.0.0.1:8001 \
bench --site dev.localhost run-tests --app frappe_sso_guard --module frappe_sso_guard.tests.test_two_instances
```

Without `SSO_PEER_SITE` and `SSO_PEER_URL` the class skips; without the peer's `sso_provider_key` and `sso_user_token_clients`, the calls on a person's behalf skip. The pull-request job runs it the same way, with a second site served on port 8001.

## 5. Without a container

Keycloak needs Java 21 and no root:

```bash
export KC_BOOTSTRAP_ADMIN_USERNAME=admin KC_BOOTSTRAP_ADMIN_PASSWORD="<a password of your own>"
bin/kc.sh start-dev --http-port=8080
```

Add `--http-management-port` with a free port if the bench's realtime server holds 9000. The bench and the browser then share `localhost:8080`, so no forwarder is needed. Set `KEYCLOAK_PASSWORD` to the same password and go on from `setup_keycloak`.

## 6. What Keycloak showed

- **From Keycloak 26.8.2 the Admin REST API refuses a token without the `kc-admin-api` client scope**, with a 401, under CVE-2026-19688. The directory reader's token had `view-users` and was refused all the same, so reconciliation stopped. The test realm's directory client now has the scope as a default; Keycloak 26.8.1 and older ignore its name on import.

- **Someone in no group gets no `groups` claim at all**, not an empty list.
- **Logging out takes two clicks.** Keycloak asks "Do you want to log out?", because the request carries no ID token and the app does not keep one.
- **`acr` is `1` for a password sign-in and `0` when the sign-in reuses Keycloak's session**, as when someone is already signed in to another application. So `sso_mfa_values` set to `1` refuses the second case. The test realm has no second factor, so the check was run as a comparison of the claim only: the values for ICRC's realm have to come from how MFA is set up there.
