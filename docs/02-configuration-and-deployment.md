# 02 - Configuration and Deployment Guide

## 1. Prerequisites & Site Config

Add the following keys to your site's `site_config.json`:

```json
{
  "force_sso": 1,
  "sso_issuer": "http://dex.localhost:5556/dex",
  "sso_provider_key": "dex_local"
}
```

### Parameters:
- **`force_sso`** (`1` or `0`):
  - Neither applies to a site without `sso_issuer`: with no identity provider to sign in through, the guard holds no one to it, and every user signs in as without the app.
  - `1`, the default when the key is absent: only the identity provider opens a web session, apart from the break-glass account. See [Closing the Other Sign-In Paths](#4-closing-the-other-sign-in-paths).
  - `0`: For a site whose users include people the identity provider does not know. Others may use a password or email link, but a User bound to the identity provider, or holding an [administrative role](#administrative-roles), is still refused any session the identity provider did not open. That includes Administrator, on a development or demo site too: use `bench browse`, or name the account in `sso_break_glass_user`. For the demo accounts of a development or test site, see `sso_password_users`.
- **`sso_issuer`** (required): Pinned issuer URL, exactly as the `iss` claim and the discovery document give it. Sign-in is refused without it. The authorization, token and key endpoints all come from this issuer's discovery document, whatever the Social Login Key says.
  - Keycloak: `https://<host>/realms/<realm>`
  - Entra ID: `https://login.microsoftonline.com/<tenant-id>/v2.0`
- **`sso_provider_key`**: Name of the Frappe `Social Login Key` record, when **SSO Identity Settings** names none.
- **`sso_break_glass_user`**: The one account that can use a password. See [Break-Glass Account](#5-break-glass-account).
- **`sso_password_users`**: For development and test sites only: the accounts that may use a password with `force_sso` at `0`, an administrative role included. See [Demo accounts on development and test sites](#demo-accounts-on-development-and-test-sites).
- **`sso_allow_impersonation`** (`1` or `0`, `0` when absent): `1` gives back Frappe's **Impersonate**, to Administrator and anyone with the "impersonate" permission on User. Each impersonation goes to the identity log as `Impersonation Allowed` and the administrators are notified. See [Closing the Other Sign-In Paths](#4-closing-the-other-sign-in-paths).
- **`sso_session_max_hours_limit`**: The longest session the site allows, 12 hours when absent. See [Session Lifetime](#3-session-lifetime).
- **`sso_mfa_values`**, **`sso_mfa_claim`**: The multi-factor authentication a token must show. See [Multi-Factor Authentication](#7-multi-factor-authentication).
- **`sso_directory_client_id`**, **`sso_directory_client_secret`**: The read-only credential for [Reconciliation](#8-reconciliation) and the [API key](#9-api-keys) check.
- **`sso_user_token_clients`**: The clients, by client ID, whose tokens issued for a person this site accepts as that person, on calls from another instance. Empty when absent. See [Calls as a person](#calls-as-a-person).
- **`sso_on_behalf_calls`** (`1` or `0`, `0` when absent): `1` keeps the tokens of each person's sign-in for their session, so that this site can call another instance as them. **`sso_on_behalf_scope`**: on Entra ID, the scope of this site's own API those calls need. See [Calls as a person](#calls-as-a-person).

These are in the site config, not in SSO Identity Settings, because a System Manager can edit the page and these limit what a System Manager can do.

Frappe's web processes keep the site config for 60 seconds, so a change to any of these can take that long to apply on a running server.

**Identity Provider Type** in SSO Identity Settings selects the immutable identifier: `sub` for Keycloak and Generic OIDC, `oid` with `tid` for Entra ID.

### Identity provider set-up

- Register the callback below as the client's redirect URI. PKCE (S256) must be allowed.
- Register `https://<your-frappe-domain>/login` as a valid post-logout redirect URI.
- Issue tokens to assigned users only: user assignment required in Entra ID, client access limited to its groups in Keycloak.
- Entra ID: add the `email` and `xms_edov` optional claims to the ID token. Without `xms_edov` an existing account cannot be bound, and without `email` no account can be bound or created.

### Administrative roles

To make the guard treat the roles of an app as administrative, name them in the app's `hooks.py`:

```python
sso_admin_roles = ["My App Administrator", "My App Data Manager"]
```

The guard always treats Administrator and System Manager as administrative, and adds the roles that the installed apps name. A user with an administrative role:

- cannot sign in with a password when `force_sso` is `0`, unless `sso_password_users` names the account;
- cannot hold an API key. See [API Keys](#9-api-keys).

---

## 2. Setting Up Social Login Key

1. Navigate to **Social Login Key** in the Desk.
2. Create or open the record matching `sso_provider_key`:
   - **Provider Name**: e.g. `dex_local`
   - **Base URL**: e.g. `http://dex.localhost:5556/dex`
   - **Custom Base URL**: Off
   - **Authorize URL**: `/api/method/frappe_sso_guard.api.callback.start`. The login page's button goes here first, where the sign-in gets its nonce, PKCE challenge and browser binding.
   - **Access Token URL**: Any value; Frappe requires the field, and the sign-in uses the discovery document's instead.
   - **Sign ups**: `Allow` to create a User at first sign-in, `Deny` to admit only existing accounts. Do not leave it empty: empty follows **Disable Signup** in Website Settings, which section 4 turns on, and would refuse every new person.
   - **Client ID**: Your registered client ID
   - **Client Secret**: Client secret
   - **Redirect URL**: Set to `http://<your-frappe-domain>/api/method/frappe_sso_guard.api.callback.handle_callback`
   - **Authorize URL Data (JSON)**: `{"response_type": "code", "scope": "openid email profile"}`

---

## 3. Session Lifetime

Two settings limit a session opened through single sign-on, and whichever limit comes first ends it:

| Setting | Where | Default | Meaning |
|---|---|---|---|
| **Session Max Lifetime (Hours)** | SSO Identity Settings | 12 | Absolute: hours after sign-in at which the session ends, however active it is |
| **Session Expiry** (`session_expiry`) | System Settings | 170:00 | Idle timeout, as `hh:mm`: every request pushes it back. 240 hours if left empty |

- **Session Max Lifetime (Hours)** must be a whole number of at least 1, and no more than `sso_session_max_hours_limit`; the page refuses anything else, and a value written past the limit by other means is held to it. A change applies to new sessions only: a session already open keeps the end it was given.
- **Session Expiry** cannot switch the idle timeout off: Frappe refuses `0:0`. It ends a session first only when set shorter than Session Max Lifetime, as it is not by default.

See [Absolute Session End](01-architecture-and-design.md#4-absolute-session-end) for how the end is enforced and its known limits.

### Idle timeout with Entra ID

The idle timeout is **Session Expiry** in System Settings. Entra ID has no idle timeout for an application, so the site sets it, and each site sets its own.

To end a session after 30 minutes without activity:

1. Open **System Settings** on the site, as a System Manager.
2. Set **Session Expiry** to `00:30`.
3. Save. Sessions open from then on get the new timeout. A session already open keeps the timeout it was given.

Or from the bench:

```bash
bench --site <site> execute frappe.db.set_single_value --args "['System Settings', 'session_expiry', '00:30']"
```

Do this on each site. Leave **Session Max Lifetime (Hours)** at 12, or lower, for the absolute end.

**What happens at the timeout.** Frappe ends its session, and the next page sends the person to Entra ID. Entra ID signs them in again **without a question** if its own session in the browser is still valid, or if the device holds a Microsoft sign-in, such as a work-managed Windows device. The person then sees the page again at once. The Frappe session ended, and the audit log shows a new **Login Success**, but the person proved nothing again.

**To make the person sign in again**, set how often Entra ID asks in a Conditional Access policy for the application: its session control **Sign-in frequency**. The Entra ID administrators own this policy. Its options and the licence it needs are Microsoft's, so check them against Microsoft's documentation for the tenant.

| You need | Set |
|---|---|
| The Frappe session ends after 30 minutes without activity | **Session Expiry** `00:30` on each site |
| The Frappe session ends 12 hours after sign-in, however active | **Session Max Lifetime (Hours)** `12` |
| The person proves who they are again after a time | Conditional Access **Sign-in frequency** on the application, in Entra ID |

Keycloak has an idle timeout of its own, **SSO Session Idle** in the realm's session settings. Set it equal to **Session Expiry**: the longer of the two is the one after which a person has to sign in again.

---

## 4. Closing the Other Sign-In Paths

With `force_sso` at 1, the guard refuses every web session the identity provider did not open, whichever path it comes through. The app also keeps the site in step with it:

- **At install and at each `bench migrate`**, it turns **Login with email link** off, turns **Disable Signup** on, and expires pending User Invitations without emailing anyone. What it changes goes to the identity log as `Site Settings Aligned`.
- **On a save from the web**, it refuses those two settings in any other state. A bench command is left alone, and the next migrate puts them back.

Changing `force_sso` runs no code: after setting it to 1 on a running site, run `bench migrate`. Until then the guard still refuses those paths, but the login page can offer them. Setting it back to 0 restores nothing: change the two settings by hand if the site needs them.

| Path | Closed by |
|---|---|
| `/login` | Redirects to the identity provider, as long as a Social Login Key is set. The form shows only at `/login?break-glass=1`, and only with a break-glass account named |
| Password login | The session guard, for everyone but the break-glass account |
| Email link | **Login with email link** off in System Settings; the session guard refuses a link already sent |
| Sign-up form | **Disable Signup** on in Website Settings |
| Password reset, setting a password | The password guard, for everyone but the break-glass account |
| Welcome email | Switched off on every User |
| User Invitation | Creation refused, pending ones expired; the session guard refuses one already sent |
| Impersonation | Refused for everyone, Administrator included, before Frappe logs it or alerts the user. This applies as soon as `sso_issuer` is set, with `force_sso` at 0 too. Each attempt goes to the identity log as `Impersonation Refused`. `sso_allow_impersonation` at 1 allows it again |

Leave **Disable Username/Password Login** in System Settings **off**. Frappe applies it to every account before checking the password, so it would also lock out the break-glass account. The password form at `/login?break-glass=1` is therefore only a page: the session guard still refuses everyone but the break-glass account, whatever address they came from.

With `force_sso` at 0, `/login` shows the form again. A User bound to the identity provider or holding an administrative role is still refused any session the provider did not open. The only exceptions are the break-glass account, `bench browse` and, on a development or test site, the demo accounts named in `sso_password_users` (see [Demo accounts on development and test sites](#demo-accounts-on-development-and-test-sites)).

---

## 5. Break-Glass Account

`sso_break_glass_user` in the site config names the one account that can sign in with a password and set one around the identity provider. With none named, nobody can. It takes shell access to set, so a System Manager cannot name themselves:

```bash
bench --site <site-name> set-config sso_break_glass_user <user>
```

- It signs in at `/login?break-glass=1`.
- Give the account its first password from the server: `bench --site <site-name> set-password <user>`, or `set-admin-password` for Administrator.
- Every sign-in by this account is written to the SSO Identity Assignment Log and emailed to **Admin Notification Emails**, so fill that field in.
- Consider two-factor authentication and **Restrict IP** on the account as well.
- Reconciliation never disables it.

### Demo accounts on development and test sites

To let the demo accounts of a development or test site sign in with a password, do these steps on the server:

1. Make sure the site has `force_sso` at `0`. The setting has no effect with `force_sso` at `1`.
2. Name the demo accounts in `sso_password_users`, as a list of patterns. In a pattern, `*` stands for any text. Keep the pattern narrow:

   ```bash
   bench --site <site-name> set-config sso_password_users '["data.manager.*@example.org"]' --parse
   ```

3. Sign in with a demo account at `/login`. The change can take 60 seconds to apply on a running server.

To stop it, set an empty list:

```bash
bench --site <site-name> set-config sso_password_users '[]' --parse
```

**Why it is necessary.** With `force_sso` at `0`, the guard still refuses a password to every account with an [administrative role](#administrative-roles). Thus the demo administrators of a test site cannot sign in when the site has an identity provider.

**Never set it on a site with real people.** A System Manager can create an account that matches the pattern and give it any role. The site config is used because only a person with shell access can change it.

Details:

- A pattern is compared with the user ID of the account. For all accounts except Administrator, the user ID is the email address. Upper and lower case are the same.
- Use `--parse`. Without it, the value is read as one pattern, not as a list.
- An account bound to the identity provider is always refused, whatever the pattern.
- The break-glass account keeps its own rule: each sign-in is logged and emailed.
- Each sign-in that the setting allows goes to the SSO Identity Assignment Log as `Password Sign-In Allowed`, with the status Warning. It is not emailed, because demo accounts sign in all day.

---

## 6. Emergency Server Bypass (`bench browse`)

When the identity provider is offline or misconfigured, an operator can log in directly from the site host via the Frappe CLI:

```bash
bench --site <site-name> browse --user Administrator --user-for-audit <operator-name>
```

Every session opened this way is written to the SSO Identity Assignment Log as **Admin CLI Bypass** and emailed to **Admin Notification Emails**.

---

## 7. Multi-Factor Authentication

The identity provider enforces MFA. The callback can also refuse a token that does not show it, which catches a sign-in flow changed at the provider or a client taken out of it:

```json
{
  "sso_mfa_claim": "acr",
  "sso_mfa_values": ["2"]
}
```

- **`sso_mfa_values`**: The accepted values, a list or a single value. Absent, nothing is checked.
- **`sso_mfa_claim`**: The ID token's claim to read, `acr` when absent. A claim holding a list, such as `amr`, passes when any of its values is accepted.
- Keycloak: map the level of authentication to `acr` in the client's flow, and set the same values.
- Entra ID: check what your tenant's tokens carry before setting this. Conditional Access can require MFA with no claim in a v2.0 ID token, and this check would then refuse everyone.

On Keycloak, `acr` also falls when a sign-in reuses an existing Keycloak session: a password sign-in showed `1` and the same person's next sign-in `0`. Choose the accepted values with that in mind, or someone already signed in to another application is refused here.

---

## 8. Reconciliation

A job disables in Frappe each bound User the identity provider has disabled or removed. It does not delete them, so their records and audit trail stay, and it ends their sessions.

1. Create a read-only credential at the identity provider, and put it in the site config:
   - Keycloak: a client with a service account holding `view-users`. From Keycloak 26.8.2, also add the `kc-admin-api` client scope to it as a default scope: the Admin REST API now refuses a token without it, with a 401, and reconciliation stops.
   - Entra ID: an application with the Graph application permission `User.Read.All`.
2. Turn on **Enable Reconciliation** in SSO Identity Settings.
3. Use **Run Reconciliation** on that page, or set **Reconciliation Schedule**: Every 15 Minutes, Hourly or Daily.

A schedule needs Frappe's scheduler on, as do the monthly report and the API key check. A new site has it off until its setup wizard finishes. While it is off the page shows a warning, and `bench --site <site> enable-scheduler` turns it on.

Safeguards:

- **Every account is read before any is changed.** If the provider fails partway, or refuses the credential, nobody is disabled. The run is logged as **Reconciliation Aborted** and emailed.
- **A run that would disable too many stops.** Past **Stop If More Than (%) Would Be Disabled**, 10 by default, nobody is disabled: a wrong realm answers that every user is gone. Up to five users may always be disabled, so that one person leaving a small site does not stop it. After a real mass departure, raise the percentage for one run.
- The break-glass account and the standard users are never disabled, and Users bound to another provider are not read.

Known limits:

- Entra ID: `accountEnabled` only. A user taken out of the application's assignment gets no more tokens but is not disabled here.
- Each user takes one call to the provider, about 3,000 on a large site. The job fails rather than waits if the provider throttles it, and the next run starts again.

---

## 9. API Keys

An API key opens no session, so neither the session guard nor the session's end applies to it. With `force_sso` at 1, a key from the web is refused unless the User:

- has **Allowed To Hold An API Key** ticked, on the User's API Access section;
- has **Restrict IP** set, to the VPN's ranges;
- holds no [administrative role](#administrative-roles).

The same rules refuse those changes on a User who already holds a key. A key created from a bench command is not refused.

Every key created is logged as **API Key Created**. A daily job reports any holder outside the rules as **API Key Alert**, and disables a holder the identity provider has disabled or removed, which ends the key. That check needs the credential in [Reconciliation](#8-reconciliation), but not **Enable Reconciliation**.

---

## 10. Single Logout

With **Enable Single Logout** on, logging out of Frappe also ends the identity provider's session. Otherwise the next visit would sign straight back in.

Frappe's logout answers in JSON, so it marks the browser with a short-lived cookie, and the next `/login` goes to the provider's `end_session_endpoint` first. The provider returns the browser to `/login`.

Known limits:

- Keycloak asks the person to confirm: Frappe keeps no ID token to send as `id_token_hint`.
- A client that logs out and never goes to `/login`, such as Frappe's `web_logout` page, ends the provider's session only on its next visit there, within five minutes.

---

## 11. Audit Log

**SSO Identity Assignment Log** is append-only: no role can create, change or delete an entry, the controller refuses Administrator too, and nothing clears old entries. The requirement is 7 years. Each entry is also written as a structured line to the pod's logs for the SOC, whose copy is the evidence: a database administrator can still change this table.

Each event also goes to Frappe's logger `frappe_sso_guard`, at INFO, or at WARNING when the status is `Refused` or `Error`. The app holds this logger at INFO: Frappe's own level, ERROR in production, would drop `Login Success` and the other INFO events.

[Frappe's structured logs](https://docs.frappe.io/framework/user/en/logging#structured-logs) choose where the lines go and their format. Set these environment variables on the web server and on the workers:

| Variable | Effect on the audit lines |
|---|---|
| `FRAPPE_STREAM_LOGGING=1` | To stderr, where the pod's log collector reads them. Without it, to `logs/frappe_sso_guard.log` and `sites/<site>/logs/frappe_sso_guard.log`, which keep 20 files of 100 KB |
| `FRAPPE_LOG_FORMAT=json` | Frappe 16.64 and later: one JSON object per line, with `timestamp` in UTC, `level`, `logger`, `site`, `message` (the event type), and the keys below at the top level |

Without `FRAPPE_LOG_FORMAT=json`, or before Frappe 16.64, a line is Frappe's text line, `<time> <LEVEL> frappe_sso_guard`, then the event as one JSON object with its own `timestamp` in UTC and `site`. For the SOC, set both variables.

The keys of an event:

| Key | Value |
|---|---|
| `event` | Always `sso_audit` |
| `event_type`, `status` | As in the table |
| `user`, `idp_identifier`, `ip_address` | As in the table, when known. `idp_identifier` is `sub` from Keycloak and `oid:tid` from Entra ID |
| `details` | What the event adds. `Login Success` gives `acr` and `amr`, how the person signed in |

If the logger fails, for example on a log file it cannot open, the sign-in goes on and the Error Log shows the failure.

Five events go to the logger only, never to the table:

- **Service Token Accepted**: each API call made with a service token. It gives the client and the path.
- **Service Token Refused**: a token that names the site's issuer but fails a check. It gives the reason, such as `InvalidAudienceError` for a token issued to another site, the client, the subject and the mapped user once they are known, and never the token.
- **User Token Accepted**: each API call another instance makes as a person. It gives the person's account, their identifier, the client and the path.
- **User Token Refused**: a token from a client in `sso_user_token_clients`, other than its service's, that fails a check after its signature, such as a person with no account bound here. It gives the reason, the client, and the person's identifier and account once they are known.
- **Session Refused**, when nobody has authenticated, such as a forged callback.

A person's own logout is `Logout`. An expired session, or one that an administrator clears, writes no event.

---

## 12. Team Membership

Off by default. With **Set Teams From Identity Provider Groups** on in SSO Identity Settings, an app holding teams, such as UCM, sets each person's teams from the groups in their token at each sign-in, before the session opens, so the session starts with the roles those teams give. On a site with no such app the setting does nothing.

- **Mapping**: a UCM Team names its group in **Identity Provider Group**, exactly as the token gives it. Several teams may name one group.
- **Keycloak**: add a Group Membership mapper to the client, with **Add to ID token** and **Full group path** on, and the same claim name as **Groups Claim** (`groups` by default). A bare name would let two groups of the same name grant the same team.
- **Entra ID**: emit the groups' object IDs, with only the groups assigned to the application.

| The token | What happens |
|---|---|
| Lists groups | The person joins each team naming one, and leaves each other team naming a group |
| Has no groups claim, as Keycloak sends for someone in no group | The same, with no groups: they sign in and leave every team naming a group |
| Says the groups are elsewhere (`_claim_names`), as Entra ID does for someone with too many | Refused, and nothing is written |

**A mapper removed by mistake** takes people out of these teams as they sign in. It fails safe, and they return at their next sign-in after it is restored. **Team Removed** rows in the log show it happening.

Each change is logged as **Team Added** or **Team Removed**, with the team, the group and the token's `iat`.

**For an app holding teams**, two hooks connect it to this app, so that neither app imports the other:

- The app names its function in `sso_set_user_teams`. This app calls it at each sign-in with the user and the groups of the token, and logs the changes it returns.
- The app reads `sso_team_membership_from_idp`, which this app sets. Each function it names returns whether the site takes team members from the identity provider.

**Simple for now**, and open to change:

- A team naming a group takes its members from the identity provider alone, and its form does not change them. Teams naming no group stay managed by hand. Only an administrator sets a team's group.
- A change at the provider applies at the person's next sign-in, or when their session ends. There is no "Refresh my access" action, and reconciliation does not update teams.
- No group naming convention: the value is compared exactly.
- The changes are in the SSO Identity Assignment Log, kept as the rest of it is, and not in the Team's version history.
- Entra ID's Graph lookup for too many groups is not built, so those people are refused.

## 13. Service accounts and calls between instances

A system, or another Frappe instance, calls the Frappe API with a client-credentials access token from the identity provider, and Frappe treats it as a dedicated User a System Manager has mapped to that client.

### Receiving calls, from Keycloak

After updating an existing site, run `bench --site <site> migrate` to install the mapping DocType before enabling service tokens.

1. In Keycloak, enable client authentication and service accounts on the calling client. Add the Frappe API audience to its access token with an audience mapper. Obtain the **service-account user's ID** from Keycloak for the subject (`sub`). The client ID appears in `azp`.
2. In the site's configuration, set `sso_issuer` to the exact trusted realm URL and `sso_service_token_audience` to the API audience, for example `frappe-api`. An empty audience leaves the feature off. Use HTTPS for the issuer and API outside local development.
3. Create a dedicated, enabled Frappe User and grant the roles needed for the integration. As a System Manager, open **SSO Service Account** in Desk and create an enabled record with the Keycloak client ID, service-account subject, and Frappe User. Saving the mapping pins it to the site's current issuer. Administrative, standard, and break-glass users are ineligible.
4. Have the service obtain an access token from Keycloak with the `client_credentials` grant. Send it in the `Authorization: Bearer` header to `/api/method/frappe.auth.get_logged_user`. A successful response contains the mapped user. Frappe applies that user's IP restrictions and permissions to API requests.

The mapping uses the signed issuer, client ID and subject. Email is optional. Disabling the mapping or Frappe User denies subsequent requests, including requests with an unexpired token. If Keycloak recreates the service account, verify its new subject and update the mapping. Keycloak client secrets stay with the caller.

### Receiving calls, from Entra ID

1. Register the receiving instance as an application. In its manifest, set `requestedAccessTokenVersion` to `2`. The app accepts v2.0 access tokens only: their issuer is the pinned `https://login.microsoftonline.com/<tenant-id>/v2.0` and their client is in `azp`. A v1.0 token has another issuer and is ignored.
2. Give the receiving application an app role, and grant it to each calling application as an application permission, with admin consent.
3. In the site's configuration, set `sso_service_token_audience` to the receiving application's **Application (client) ID**, which v2.0 tokens carry in `aud`. Set **Identity Provider Type** to Entra ID in SSO Identity Settings.
4. Map each calling application in **SSO Service Account**: its Application (client) ID as the Client ID, and the `sub` of one of its tokens as the subject.

Entra ID marks no access token with a type, so the app tells a token issued to an application from one issued for a person by its claims: it refuses a token with `scp`, the delegated scopes, or with an `idtyp` other than `app` where the registration emits that optional claim. Such a token is a person's, accepted only from a client named in `sso_user_token_clients`: see [Calls as a person](#calls-as-a-person). Entra ID is tested against a mock only.

### Calling another instance

The calling instance holds a client of its own at the identity provider, in its site configuration, where the vault writes the rotated secret:

```bash
bench --site <site> set-config sso_service_client_id <client id>
bench --site <site> set-config sso_service_client_secret <secret>
```

`sso_issuer` is the same pinned issuer as for sign-in. A call names the instance it is for by that instance's `sso_service_token_audience`:

```python
from frappe_sso_guard.services.service_calls import call_instance

reply = call_instance("GET", "https://other.example.org/api/method/frappe.auth.get_logged_user", "frappe-other")
```

- **Keycloak** puts an audience in a token through a client scope. Give the calling client an optional client scope named after the audience, with an **Audience** mapper that adds it to access tokens; the app asks for that scope.
- **Entra ID**: the app asks for `<audience>/.default`. Use the receiving application's Application (client) ID as the audience on both sides.
- The token is kept for the site until 60 seconds before it expires. If the other instance answers 401, the token is replaced and the request sent once more, so a body must be data or JSON, not a stream.
- A rotated secret is read from the site configuration at the next token request, once Frappe has reloaded it. A token already held stays valid until it expires.
- The call carries the calling instance's own identity only; for a call as the person signed in, see [Calls as a person](#calls-as-a-person). Idempotency, queueing and what to do while the other instance is down are left to the callers.

### Calls as a person

A call can also run on the other instance as the person using this one, with that person's rights there. The calling instance sends a token the identity provider issued for the person to one of its clients, and the called instance accepts it as the account the person's own sign-in there bound to them. Nobody is created by such a call: a person with no account bound on the called instance is refused.

**On the called instance**, name the calling instance's client in the site config, as a list:

```bash
bench --site <site> set-config sso_user_token_clients '["<client id>"]' --parse
```

It is in the site config because a client named there acts as anyone it holds a token for. The token is checked as a service token is: signature, the pinned issuer, `sso_service_token_audience` as its audience, and expiry. Then:

- **Keycloak**: the account bound to its `sub`. A client may send both its service's token and people's: a token whose client and subject an **SSO Service Account** maps is the service's, and is refused while that mapping is disabled.
- **Entra ID**: a v2.0 token issued for a person, with `scp` and an `idtyp`, where present, of `user`; the account bound to its `oid` and `tid`.
- As for a service account, the account must be enabled, hold no administrative role, and be neither a standard user nor the break-glass account. Its IP restriction applies, to the calling instance's address, and so do its permissions.
- An identifier bound to more than one account is refused, as it is at sign-in.
- Each call is logged as `User Token Accepted`; a refusal after the signature as `User Token Refused`.

**On the calling instance**, the token the person's sign-in received is exchanged at the identity provider for one issued for the called instance, while the person is signed in. Turn it on in the site config:

```bash
bench --site <site> set-config sso_on_behalf_calls 1
```

```python
from frappe_sso_guard.services.service_calls import call_instance_on_behalf

reply = call_instance_on_behalf("GET", "https://other.example.org/api/method/frappe.auth.get_logged_user", "frappe-other")
```

The exchanged token's client is the calling instance's sign-in client, so that is the client the called instance names in `sso_user_token_clients`. No Frappe Connected App is used, and no token is written to the database.

- **Keycloak**: standard token exchange (RFC 8693, Keycloak 26.2 or later). On the calling instance's sign-in client, turn on **Standard token exchange** under **Capability config**, and add the called instance's audience client scope as an optional client scope, as for a service's client. The exchanged token holds the person's `sub`, the sign-in client in `azp` and the called instance's audience, and lives as long as the realm's access tokens.
- **Entra ID**: the On-Behalf-Of flow, which exchanges only a token issued for the calling instance's own API. On the calling instance's application, expose an API with a delegated scope and name it in the site config: sign-in then also asks for it and for `offline_access`. On the called instance's application, expose a delegated scope as well, add it to the calling application's API permissions and grant admin consent: nobody is there to consent when the call is made. The calling instance asks for `<audience>/.default`.

  ```bash
  bench --site <site> set-config sso_on_behalf_scope "api://<calling application ID>/Frappe.Call"
  ```

How the tokens are held:

- Sign-in keeps the access and refresh tokens the identity provider returned, for that session only: in Redis, encrypted with the site's encryption key, under a digest of the session ID, so that only a request in that session reaches them. They are removed when the person logs out, and expire at the session's absolute end at the latest. A session that ends any other way, by expiring, or when an administrator or reconciliation disables the person, leaves them in Redis until that end, where no request can reach them, as Frappe no longer accepts that session's ID. A session that sign-in through the identity provider did not open, such as the break-glass account's, holds none.
- An exchanged token is kept for the session until 60 seconds before it expires. The person's token is renewed with the refresh token before it expires, by one request of the session at a time. If the called instance answers 401, a new token is exchanged and the request sent once more.
- `SignInRequiredError` is raised when no token can be had for the person until they sign in again: in a background job, a request made with an API key or a service token, a session opened before the setting was turned on, once their session at the identity provider has ended, or when the identity provider asks for consent or another factor. Their tokens are then dropped. Any other refusal raises `TokenRequestError` with the OAuth error code, never the identity provider's text.
- Work done outside the person's session calls with `call_instance`, as the service.

Limits:

- Keycloak refuses the exchange once the person's session there has ended, and its **SSO Session Idle**, 30 minutes by default, may be shorter than the Frappe session: a renewal on a call extends it, but a person who makes no such call for longer must sign in again before the next one.
- The called instance does not check the exchanged token for multi-factor authentication: the calling instance's sign-in did.
- Tokens lost from Redis, by a flush or eviction, mean the person must sign in again before the next call.
- Entra ID is tested against a mock only. Keycloak 26.8.2 is tested with two instances: see [Two instances](04-local-development-with-keycloak.md#two-instances).
