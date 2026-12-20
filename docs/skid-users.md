# skid users

skid's admin creates users by email. A user signs in with a link sent by
email and creates their own client keys. Each key has its own model scope,
token quota and machine label, and a key also reads skid's usage hub (T3
Code's usage limits) for the accounts its models run on. Code:
`internal/skidusers/`, `internal/api/handlers/management/skid_hub.go`,
`sdk/api/handlers/skid_users.go`. See also [FORK.md](../FORK.md).

## Model

- **User**: email (unique, used to sign in), name, disabled, and the admin's
  ceiling over all of the user's keys: a `scope` and `limits`. The admin can
  also set `hide_opencode_go_windows`, which keeps the temporary Go aliases
  out of that user's usage hub (for a client that reads Go from its own quota
  source).
- **Key**: name, disabled, `scope`, `limits` and `machine`. The admin can also
  disable a key (`admin_disabled`), which its user cannot undo; the user's own
  switch is separate. skid stores only
  its SHA-256 and shows its last four characters. A new key is
  `sk-skid-u-<48 hex>` and is shown once. A deleted key's hash is kept and
  refused, even if a copy of the key is still in `config.yaml`.
- **Scope** has the fields of `access.model-scopes` without the selectors:
  `providers`, `models`, `excluded-providers`, `excluded-models`, matched the
  same way. A request must pass the `access.model-scopes` rule that applies to
  it, the user's scope and the key's scope.
- **Limits** cap the tokens spent per calendar window in skid's time zone
  (`TZ`): `daily` (resets at midnight), `weekly` (Monday midnight) and
  `monthly` (the first). Zero means no limit. Tokens are uncached input,
  cache writes and output (reasoning included); cache reads are free. Every
  request that reports tokens counts, failed or cancelled ones too. A request
  is refused when the key's or the user's window is full: OpenAI-format
  clients get 429 `insufficient_quota`, Anthropic-format 429
  `rate_limit_error`, Gemini-format 429 `RESOURCE_EXHAUSTED`, and the message
  names the reset time. Usage is counted after each response, so requests
  already running when a window fills can still finish past the limit.
- **Machine**: `label` and `kind` (`server`, `cloud`, `linux`, `desktop`,
  `laptop`, `mac-mini`, `mac-studio`), as T3 Code labels machines. The setup
  script reports the machine it runs on (`source: "detected"`); a label the
  user sets (`source: "user"`) is never replaced by a report.

A user key reaches only the routes that run a model request through the
scope and quota checks, or list models: chat and text completions, Responses
(and its websocket and compaction), Messages and token counting, Gemini
generate and count, interactions, images, speech, and the model listings
(`skidusers.UserRouteAllowed`). Everything else answers 403 to a user key,
including the Codex realtime, live and alpha-search routes, the Muse Code
relay (`/muse-code`), the AI Studio
websocket gateway (`/v1/ws`), video generation (unmetered, and its results
could not be fetched), upstream's websocket tunnel (`/v1/tunnel`, which checks
`config.yaml`'s keys itself, so a user key copied there is refused before it
reaches the tunnel), and any route a later upstream merge adds until it is
reviewed (a test walks every route).

Not supported with users: Home mode (as with `access.model-scopes`), a config
or auth store other than files (`skid-users.json` is a local file), and a
plugin access provider registered as exclusive (it drops the user key
provider). Quotas count tokens, so image, video and speech requests that report
none are not metered; leave those models out of a capped user's scope.
Windows start on the hour, so in a time zone with a half-hour offset they start
up to 30 minutes off. Usage recorded in the last seconds before skid stops can
be lost: it is saved every 30 seconds and when the server stops, but upstream's
usage queue is not drained first.

## Files

`skid-users.json` (users, key hashes, deleted key hashes, sessions) and
`skid-usage.json` (hourly usage per key and model, kept 35 days) sit next to
`config.yaml`, mode 0600. Back them up with it. Usage is saved every 30
seconds. If either file cannot be read, user keys are refused and skid does not
fall back to letting requests in.

With no user and no key in `config.yaml`'s `api-keys`, skid lets every request
in, as upstream does, unless `SKID_PANEL_URL` or `SKID_REQUIRE_KEY` is set.
Once a user exists, or a user key was ever deleted, a request needs a key.
After every key has moved into users, `config.yaml` no longer guards skid, so
set one of those variables and back up both files.

skid stores keys only as hashes, but a request's key still reaches usage
plugins as upstream passes it (`Record.APIKey`), as for keys in `config.yaml`.
Request logging skips `/v1/skid/*`, whose bodies hold sessions and new keys.

Windows follow skid's time zone, so set `TZ` in its container (for example
`Asia/Ho_Chi_Minh`); without it they reset at UTC midnight. A scope takes at
most 100 patterns per list, each up to 200 characters.

## Environment

| Variable | Meaning |
| --- | --- |
| `SKID_PANEL_URL` | The dashboard's base URL, such as `https://skid.example.ts.net:8317`. Sign-in links point at `<SKID_PANEL_URL>/management.html#/account?token=…`. Without it no link is made. |
| `SKID_SMTP_URL` | `smtp://user:password@host:587` (STARTTLS required) or `smtps://user:password@host:465`, with the user and password URL-encoded (`skid%40example.com`). A Mailgun domain in the EU region uses `smtp.eu.mailgun.org`. Without it no mail is sent; the admin can copy a link instead. |
| `SKID_MAIL_FROM` | The From address, such as `skid <skid@example.com>`. |
| `SKID_REQUIRE_KEY` | `1` makes every request need a key even with no user and no key in `config.yaml`, as setting `SKID_PANEL_URL` does. Then a lost `skid-users.json` never leaves skid open. |

## User API

Under `/v1/skid`, outside the client-key middleware. Requests take
`Authorization: Bearer <session>`, except where noted. JSON in and out.

| Request | Body | Answer |
| --- | --- | --- |
| `POST /auth/email` (no auth) | `{"email"}` | 202, whether or not the address is a user's. Rate limited per address (1 a minute, 10 a day) and per IP (20 an hour). |
| `POST /auth/verify` (no auth) | `{"token"}` from the link | `{"session", "user": UserView}`; the link works once, for 15 minutes. 401 when used or expired. |
| `POST /auth/logout` | | 204 |
| `GET /me` | | `{"user": UserView}` |
| `GET /models` | | `{"models": [{"id", "owned_by", "providers"}]}`: the models the user's scope allows |
| `POST /keys` | `KeyPatch` | 201 `{"key": KeyView, "secret"}`; the secret is shown only here. At most 20 new keys an hour and 50 keys in all. |
| `PATCH /keys/:id` | `KeyPatch` | `{"key": KeyView}` |
| `DELETE /keys/:id` | | 204 |
| `GET /usage?range=24h\|7d\|30d[&key=<id>]` | | `Series`, all the user's keys (deleted ones too) or one |
| `PUT /key/machine` (auth: the key itself) | `{"label", "kind"}` | 204; what the setup script sends |

A session lasts 30 days from sign-in and ends when the user is disabled or signs out.

## Admin API

Under `/v8/management`, with the management key.

| Request | Body | Answer |
| --- | --- | --- |
| `GET /skid/users` | | `{"users": [UserView]}` |
| `POST /skid/users` | `UserPatch` (needs `email`) | 201 `{"user": UserView}` |
| `PATCH /skid/users/:id` | `UserPatch` | `{"user": UserView}` |
| `DELETE /skid/users/:id` | | 204; the user's keys are refused from then on |
| `POST /skid/users/:id/sign-in-link` | | `{"url", "expires_at"}`, to pass on by hand |
| `POST /skid/users/:id/keys` | `KeyPatch`, or `KeyPatch` + `{"import": "<key>"}` | 201 `{"key", "secret"}`; with `import`, a key from `config.yaml`'s `api-keys` (16 characters or more) becomes the user's and is removed from `config.yaml` (no `secret` then) |
| `PATCH /skid/users/:id/keys/:keyId` | `KeyPatch` | `{"key": KeyView}`; here `disabled` sets the admin's switch (`admin_disabled`) |
| `DELETE /skid/users/:id/keys/:keyId` | | 204 |
| `GET /skid/users/:id/usage?range=…[&key=<id>]` | | `Series` |
| `GET /skid/models` | | every registered model, as `GET /v1/skid/models` |

## Shapes

```
UserView  {id, email, name?, created_at, disabled, scope?, limits, windows: [Window], keys: [KeyView]}
KeyView   {id, name?, last4, created_at, last_used_at?, disabled, admin_disabled, scope?, limits, machine?, windows: [Window]}
Window    {window: "daily"|"weekly"|"monthly", used, limit, reset_at}   // limit 0: none
Scope     {providers?, models?, excluded-providers?, excluded-models?}
Limits    {daily?, weekly?, monthly?}                                    // tokens
Machine   {label?, kind?, source?: "detected"|"user"}
UserPatch {email?, name?, disabled?, scope?, clear_scope?, limits?}
KeyPatch  {name?, disabled?, scope?, clear_scope?, limits?, machine?, clear_machine?}
Series    {from, step: "hour"|"6h"|"day", points: [{start, r, in, cr, cw, out}],
           models: [{model, r, in, cr, cw, out}], total: {r, in, cr, cw, out}}
```

In a series, `r` is requests, `in` uncached input, `cr` cache reads, `cw` cache
writes and `out` output tokens; quota tokens are `in + cw + out`. A field left
out of a patch stays as it is; `clear_scope` and `clear_machine` remove the
scope or the user's machine label.

## Usage hub

T3 Code's `cliproxy` usage source sends its "management key" as a bearer to
`GET /v0/management/auth-files` and `POST /v0/management/api-call`. A user's
key works there in place of the management key:

- `auth-files` lists the enabled `codex`, `claude` and `xai` accounts whose
  provider serves a model the key (and its user) may use, with only the fields
  T3 reads, plus one `xai` account per quota window that has a limit (the fuller of the key's and the user's), named `skid daily limit` and
  so on, which T3 shows under Grok. With `SKID_T3_OPENCODE_GO_AS_XAI`, the
  OpenCode Go windows are listed too when the key may use `opencode-go` and
  its user has not set `hide_opencode_go_windows`.
- `api-call` only makes the usage requests T3 makes for those accounts. skid
  builds the request itself: the URL must be one of them, only known headers
  pass, the account's token goes into `Authorization` only, redirects are not
  followed, and only the status and body come back. Answers are cached for a
  minute.
- Antigravity is never listed or read: Google flags accounts that call its
  internal Cloud Code quota APIs and exposes no quota API to external clients
  (pingdotgg/t3code#43026). The generic `api-call` also refuses every
  `/v1internal:` request to those hosts.
- Every other management route, `reset-quota` included, answers 403 to a user
  key. Any other client credential (a disabled or deleted user key, a session,
  a key in `config.yaml`) answers 401 without counting toward the management
  login ban, so the management key must differ from every client key.

Only OAuth logins are listed or read: an API key account's key is never sent
to a usage host. The one exception is OpenCode Go under
`SKID_T3_OPENCODE_GO_AS_XAI`, whose key reaches only Go's own usage endpoint,
as for the admin. The hub ignores `allow-remote`: a user key reads usage from
anywhere skid is reachable. It honors an `access.model-scopes` rule that names
the key, but not rules picked by headers alone (T3 sends its own headers) or a
catch-all rule (with neither keys nor headers), which Claude Code's header rule
usually comes before: the hub may list an account that one of the key's CLIs
cannot use. A Codex usage answer includes the account's email, as `auth-files`
does. The setup script switches T3's skid usage source from the
management key to the machine's key once skid accepts that key for the hub.

T3's HTTP usage source can also read `GET /quota` with the same client key.
It returns version 1 quota JSON containing the key and user's daily, weekly
and monthly token usage (with percentage and cap when a limit is configured,
or the user's aggregate token counts when unlimited), plus one account per
upstream subscription (Claude, Codex, Grok and OpenCode Go) whose provider is
allowed by the key's effective scope. Upstream subscription reads share the
one-minute hub cache and omit account emails. The setup scripts add this HTTP
source alongside the `cliproxy` hub, and the route refuses management keys,
sessions and keys that do not belong to an enabled user.

## Moving an existing setup over

1. Deploy, with `TZ`, `SKID_PANEL_URL` and the SMTP settings.
2. Add `skid-users.json` and `skid-usage.json` to the backups. Create each
   user, and import the keys they already use from `config.yaml` (the Users
   page, or `POST /v8/management/skid/users/:id/keys` with `import`). The
   machines that use them keep working, except on the routes user keys never
   reach (Codex realtime, live and alpha search, the AI Studio gateway, video, the
   websocket tunnel).
3. Rerun the setup script on each machine: it labels the key with the machine
   and moves T3 Code's usage source to the key.
4. Rotate the management key, so the copies friends hold stop working.
