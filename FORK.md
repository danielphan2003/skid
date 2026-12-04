# skid

A thin fork of [router-for-me/CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI).
It adds one routing strategy, per-client model scopes, a client setup script
and a native OpenCode Go upstream, and keeps each in its own files, so upstream
merges into it cleanly.
It follows the multi-account setup Theo describes in
["If you have a Claude sub, watch this"](https://www.youtube.com/watch?v=D8PikZ1KhUo):
spend the quota that resets soonest, keep sessions on one account, and use
websockets for Codex.

## What differs from upstream

- `routing.strategy: soonest-reset` (`sdk/cliproxy/auth/selector_soonest_reset.go`):
  routes to the Claude or Codex OAuth credential, or OpenCode Go key, whose
  weekly quota resets first, so expiring quota is spent before quota that still
  has days left. Credentials whose window is unknown are routed to in ID order
  until each one answers and reports its window. Other API keys, other
  providers, and credentials that never report a weekly window come after
  those, in ID order. Exhausted credentials are skipped through upstream's
  normal cooldown.
- `access.model-scopes` (`internal/config/api_key_model_scope.go`,
  `sdk/api/handlers/model_scope.go`): limits what each client can list and
  call, so each coding CLI sees only its own family of models and the Claude
  subscription is reachable only from Claude Code. A rule picks requests by
  client key (`keys`), by header (`headers`: the rule applies when any named
  header has a value matching one of its patterns), or both, when the key and
  a header must both match; a rule with neither applies to every request. The first rule that matches wins, and a
  request no rule matches keeps full access. Header names and values, models
  and providers match without case; keys match exactly. Every CLI already says
  who it is, so one shared key works:

  ```yaml
  access:
    model-scopes:
      - headers: {user-agent: ["claude-cli/*", "claude-code/*"]}   # Claude Code
        providers: ["anthropic"]           # provider or owned_by
      - headers: {user-agent: ["opencode/*"]}                      # OpenCode
        providers: ["opencode-go"]
        models: ["opencode-go/*"]          # model ID globs
      - headers: {user-agent: ["*agy_acp*"]}                       # Antigravity's ACP server
        providers: ["antigravity"]
        models: ["gemini-*"]
      - headers: {originator: ["*"], x-codex-window-id: ["*"]}     # Codex, also inside T3 Code
        providers: ["openai"]
      - excluded-providers: ["anthropic", "claude"]  # everyone else: not the Claude subscription
  ```

  Headers identify a client but do not authenticate it: anyone holding a key
  can send Claude Code's user agent. The key still decides who gets in; the
  headers keep each of the key holder's CLIs on its own models. Codex names
  its originator and user agent after the app that embeds it (`T3 Code` in
  T3), so match Codex on any `originator` or its `x-codex-window-id`, and put
  that rule after the rules that match a user agent. Codex's model list sends
  `originator` but no window ID.

  A scoped request sees only in-scope models in every listing (OpenAI and
  Anthropic `/v1/models`, the Codex catalog, Gemini `/v1beta/models`, and the
  single-model lookups). Every generation path (Chat Completions, Responses and
  its websocket, compaction, decisions, Messages and token counting, Gemini, images,
  videos, speech) narrows the request to the providers its scope allows. When
  none remain, it refuses the request the way the called API refuses a model
  the caller cannot use, so each client shows its own native error: OpenAI's
  404 `model_not_found` (a websocket error event on the Responses websocket),
  Anthropic's 404 `not_found_error`, Google's 404 `NOT_FOUND`, and, for rules
  that name `opencode-go`, OpenCode Go's 400 "Model is unavailable". A model that
  two providers serve, such as a Claude model on Claude OAuth and on
  Antigravity, reaches only the allowed provider. The rules are managed through
  upstream's generic v8 API, `GET`/`PUT`/`PATCH`/`DELETE
  /v8/management/config/access/model-scopes`, and take effect on the config
  reload. Not covered: the Codex realtime, live, and alpha-search routes, which
  call Codex credentials directly without naming a model, the Muse Code
  relay's `/muse-code/config`, `search` and `browser_open`, which call Meta
  credentials the same way, upstream's
  `/v1/tunnel`, which relays bytes between peers holding the same key and
  reaches no model or credential, and Home mode, where
  every request resolves to provider `home`, which the registry does not know:
  there a rule that lists `providers` refuses every model and a rule that only
  excludes allows every model, so do not enable Home alongside scopes. The dashboard does not show the rules.

  Upstream code touched: one field in `SDKConfig`, one v8 path mapping in
  `config_v8.go`, the provider-resolution call sites in
  `handlers_execution.go` and `handlers_stream.go` (including
  `HasAlternativeExecutionTarget`, so the Responses websocket fails over in
  place only to a credential in scope), the catalog writer in
  `handlers_interceptors.go`, Gemini's single-model lookup, and one condition
  in the Responses websocket so a refusal reaches the client as an error event.
- Client setup scripts (`internal/setup/`): `GET /setup` (bash) and
  `GET /setup.ps1` (PowerShell), served without a key. Run once per machine
  (`curl -fsSL <url>/setup | bash`, or `irm <url>/setup.ps1 | iex`). A script:
  - stops before changing anything if `claude`, `codex` or `opencode` is
    missing (the bash one also needs `curl` and `python3`), and reports all
    of them;
  - takes the client key from `SKID_API_KEY`, the key file, or a prompt,
    saves it to `~/.config/skid/key` for the current user only, and never
    prints it;
  - configures the first URL in `SKID_SETUP_URLS` (comma-separated, in order
    of preference) that accepts the key, or the URL it was fetched from when
    that is unset. Daniel's machines are all on the tailnet, so his skid lists
    the tailnet URL first and the public one only for a machine off the
    tailnet: the tailnet path is shorter and skips Cloudflare (Daniel,
    2026-11-08);
  - points Claude Code (`settings.json`: `ANTHROPIC_BASE_URL` and an
    `apiKeyHelper`), Codex (`config.toml`: provider `skid` on the Responses
    API, the default) and OpenCode at skid. OpenCode gets
    [opencode-cliproxy](https://github.com/danielphan2003/opencode-cliproxy),
    vendored unchanged as `internal/setup/opencode-cliproxy.ts` (commit and
    sha256 pinned in `setup.go` and checked by a test), installed as
    `plugins/skid` with provider id `skid`, so OpenCode lists skid's models
    itself;
  - replaces the providers earlier setups pointed at skid (`cliproxy`,
    `citadel*`), keeps everything else, keeps a `.bak-skid` copy of each file
    from before its first run, and changes nothing on a rerun;
  - labels the key with the machine (`PUT /v1/skid/key/machine`), named the
    way T3 Code names machines: the friendly host name (macOS ComputerName,
    Linux `PRETTY_HOSTNAME`, then the host name; Windows `COMPUTERNAME`) and a
    kind from the DMI chassis type, virtualization markers or the Apple model;
  - when T3 Code is installed (`${T3CODE_HOME:-~/.t3}/userdata/settings.json`),
    backs that file up (`settings.json.bak-skid-<UTC time>`), points every
    `cliproxy` usage source on a skid URL at the client key instead of the
    management key (once skid takes that key for the hub; a source is added
    when there is none), and runs T3's Antigravity provider on skid
    (`authMethod: gemini-api-key`, the key, `GOOGLE_GEMINI_BASE_URL`). T3 moves
    a key written into `settings.json` into its own secret store; a rerun
    compares the key with that store and changes nothing.

  With header-picked model scopes, each CLI then sees only its own models.
  The scripts hold no secret. Upstream code touched: one line in
  `server_routes.go`.
- OpenCode Go as a native upstream (`internal/opencodego/`,
  `internal/runtime/executor/opencode_go_executor.go`,
  `sdk/cliproxy/service_opencode_go.go`). See [below](#opencode-go).
- Model details in the OpenAI-format `/v1/models`
  (`sdk/api/handlers/openai/model_list_metadata.go`): besides `id`, `object`,
  `created` and `owned_by`, each entry carries `display_name`,
  `context_length` and `max_completion_tokens` when skid knows them, and
  `reasoning_efforts` when the model's levels are set explicitly in the config
  (`thinking.levels`; defaults are left out). A client that presents models it
  does not know itself, such as OpenCode through opencode-cliproxy, gets
  their names, limits and efforts from skid. `openai-compatibility` models take
  `max-completion-tokens` for the output limit, and OpenCode Go's models take
  theirs, and their reasoning efforts, from Go's catalog. Upstream code
  touched: one call and one comment in `openai_handlers.go`, one field and its
  getter in `OpenAICompatibilityModel`, one interface and three lines in
  `buildConfiguredModelInfo` (`service_models.go`), and the two limits in
  `ComputeOpenAICompatModelsHash` (`internal/modelconfig/model_hash.go`).
- Bare Gemini names for Antigravity's effort variants
  (`sdk/api/handlers/antigravity_effort_variant.go`). Antigravity names each
  Gemini model by its default effort and the catalog lists one variant, for
  example `gemini-3.8-flash-high`. The variants are one model, and an effort the
  client sends overrides the default (upstream #7037). Gemini API clients, such
  as Antigravity's own ACP runtime used with an API key, ask for the bare name
  (`gemini-3.8-flash`) and send the effort in the body. When nothing serves a
  `gemini-*` name, skid serves it with its `-high`, `-medium`, `-low` or
  `-xhigh` variant, in that order, provided Antigravity alone serves that variant, so a
  model never moves to another subscription. A thinking suffix is kept, the
  client's scope still applies to the variant, and listings are unchanged. New
  Gemini models work without an `oauth-model-alias` entry. Since v8.1.3,
  upstream's Antigravity executor sends the variant that matches the requested
  effort (`selectThinkingVariant`), after the scope check, so a `models` or
  `excluded-models` pattern on an effort suffix (`gemini-*-xhigh`) does not
  limit the effort; `oauth-excluded-models` is what keeps a variant out. Upstream code
  touched: one fallback in `getRequestDetailsWithOptions`
  (`handlers_routing.go`).

- Users with their own keys (`internal/skidusers/`, see
  [docs/skid-users.md](docs/skid-users.md)). The admin creates users by email;
  a user signs in with a link sent by email (`SKID_PANEL_URL`,
  `SKID_SMTP_URL`, `SKID_MAIL_FROM`) and creates keys, each with its own model
  scope, token quota (daily, weekly, monthly) and machine label, under a
  ceiling the admin sets per user. Keys are stored only as SHA-256 hashes in
  `skid-users.json` next to `config.yaml`; usage per key and model in
  `skid-usage.json`. A key from `config.yaml`'s `api-keys` can be imported into
  a user (it then leaves `config.yaml`), and a deleted key stays refused even if
  a copy is left there. A user's key also reads the usage hub that T3 Code's
  usage limits use (`GET /v0/management/auth-files`, `POST
  /v0/management/api-call`), restricted to the accounts its models run on and to
  the usage requests T3 makes, with skid building each request itself
  (`internal/api/handlers/management/skid_hub.go`); every other management route
  refuses it. Admin routes: `/v8/management/skid/*`; user routes: `/v1/skid/*`.
  The dashboard (skid-panel) has a Users page and a `#/account` view for users.
  Upstream code touched:

  | File | Edit |
  | --- | --- |
  | `internal/access/config_access/provider.go` | register the user key provider first, always |
  | `internal/config/api_key_model_scope.go` | `And`/`Also`: a scope that also requires the user's and key's scopes |
  | `sdk/api/handlers/model_scope.go` | combine those scopes; refuse disabled keys and used-up quotas at the two choke points |
  | `internal/api/server_routes.go` | open the store, add `/v1/skid/*`; refuse user keys on upstream's `/v1/tunnel`, which checks `config.yaml`'s keys itself (`skidusers.DenyUserKey`) |
  | `internal/api/server_management.go`, `server_management_v8.go` | the hub middleware before the management key check; the admin routes |
  | `internal/api/server.go` | save usage when the server stops |
  | `internal/api/middleware/request_logging.go` | never log `/v1/skid/*` bodies (sessions, new keys) |

Everything else is upstream configuration:

- Session affinity: `routing.session-affinity: true`. Add
  `routing.session-affinity-rebind-on: quota` so a transient 5xx doesn't move a
  session and throw away its prompt cache.
- Codex upstream websockets: turn on `websockets` for each Codex auth file in
  the management dashboard, and set `supports_websockets = true` on the Codex
  client's model provider.
- Dashboard: upstream [CPAMC](https://github.com/router-for-me/Cli-Proxy-API-Management-Center).
  Its strategy dropdown doesn't list `soonest-reset`, so it shows
  `round-robin`. It only writes fields you edit, so the setting survives.

## OpenCode Go

An `openai-compatibility` entry named `opencode-go` is served natively. Every
other entry stays generic, and so does this one under any other name:

```yaml
api-keys:
  openai-compatibility:
    - name: opencode-go
      prefix: opencode-go # clients ask for opencode-go/<model>
      base-url: https://opencode.ai/inference/go/openai/v1
      keys:
        - api-key: "<Go key>"
        - api-key: "<another Go subscription's key>"
```

The entry keeps everything the generic provider does: its keys, editing in the
dashboard, and Chat Completions translation (Go translates for models whose own
API differs). On top of that:

- **Models** come from Go's catalog, `https://opencode.ai/inference/go/v1/models`,
  fetched when the entry appears and hourly after. The entry needs no `models`;
  any it lists keep their settings, and the catalog adds the rest. A failed
  fetch keeps the last list. Before the first fetch succeeds, only the entry's
  own `models` are served. A model's reasoning efforts in the catalog are the
  levels skid accepts for it: an OpenAI-format request with an effort Go does
  not list for that model is refused, as `high` on `kimi-k3` (`max` only).
  Models whose catalog entry lists no efforts get skid's default.
- **`x-opencode-session`**, the conversation ID Go routes and caches by, is set
  on every request (`internal/opencodego/session.go`):
  1. a value the client sends itself (OpenCode, Hermes, Pi) is forwarded as is;
  2. otherwise the conversation identity skid derives for session affinity
     (Claude Code, Codex, OpenCode and Pi headers, body signals, or the hash of
     the conversation's opening), with a subagent or fork resolving to its
     parent's ID, so they share Go's prompt cache;
  3. with no such signal, no header. Never a per-request or constant value.

  It replaces a `headers: x-opencode-session` entry, which is no longer needed.
- **Usage windows.** Each key's 5-hour, weekly and monthly windows are read from
  `https://opencode.ai/zen/go/v1/usage` after its requests, at most every five
  minutes, and recorded as the key's quota (`X-Opencode-Go-*` signals), so
  `soonest-reset` ranks keys by their weekly reset. When a window is exhausted
  (Go's `429 GoUsageLimitError`, or a reading that says so), paid models on that
  key cool down until the window resets and its requests move to the next key.
  Go's free models stay usable on it. A key whose reading shows an exhausted
  window sits out even if Extra Usage would let Go bill the request to the
  workspace's balance.
- **Pooling.** Each key is its own credential, so several Go subscriptions pool
  like OAuth accounts do. Keys from the same workspace share one allowance, so
  only keys from different workspaces add quota.
- **Listed as hub accounts** (`internal/api/handlers/management/auth_files_opencode_go.go`).
  The legacy `GET /v0/management/auth-files` lists each Go key
  as an account with provider `opencode-go`, its credential ID, its
  `auth_index`, `runtime_only: true` and `source: "config"`, never the key.
  `POST /v0/management/api-call` with that `auth_index` already fills in the
  key for `$TOKEN$`, so a client that reads a hub's accounts this way, such as
  T3 Code's usage limits, can read each key's windows from
  `https://opencode.ai/zen/go/v1/usage` without holding a Go key itself. The
  v8 `credentials` list leaves Go keys out, because the management panel reads
  them from the `openai-compatibility` config and would show them twice. The
  paginated form of the legacy list (`page`, `page_size`) leaves them out too.
  An `api-call` with a Go key only reaches the entry's own host; any other URL
  is refused, so the key never leaves for another service.
- **Antigravity is not a usage source.** Google flags accounts that call its
  internal Cloud Code quota APIs and Antigravity exposes no quota API to
  external clients (pingdotgg/t3code#43026). The legacy auth-files list leaves
  the login out, the user hub neither lists nor reads it, and the generic
  `api-call` refuses every `/v1internal:` request to Google's Cloud Code hosts
  (and, since the agy backend, has no Antigravity token to send anyway).
  The v8 credentials list still shows the login, for the dashboard.
- **Shown as Grok in T3, for now** (`internal/api/handlers/management/api_call_opencode_go.go`).
  T3 reads only `codex`, `claude` and `xai` accounts from a hub.
  With `SKID_T3_OPENCODE_GO_AS_XAI=1` in skid's environment, the hub for skid
  user keys also lists each Go key as three `xai` accounts, one per usage
  window, because Grok's billing response (and T3's reader) holds one window:
  emails "OpenCode Go 5h", "OpenCode Go weekly" and "OpenCode Go monthly"
  ("OpenCode Go 2 5h" and so on for a second key), IDs `<key ID>:xai:<window>`,
  auth indexes `<key index>:<window>`. The Grok usage request T3 makes for each
  (`https://cli-chat-proxy.grok.com/v1/billing`) is answered from Go's usage
  endpoint with that window in Grok's shape; T3 labels the 5-hour one
  "Subscription". Such an account answers nothing else. The management key's
  own `GET /v0/management/auth-files` list never carries them, and a user with
  `hide_opencode_go_windows` gets none either (their client reads Go from its
  own quota source). T3 under the management key reads Go from factory's HTTP
  quota source (`hosts/supercomputer/install/.local/bin/t3-quota`), which needs
  the plain `opencode-go` entries. Unset the variable once T3 reads
  `opencode-go` from a hub, or skid's users lose Go's windows.

To go back to the generic provider, rename the entry (keep `prefix`, so model
names don't change) and give it a `models` list again.

Why this shape: upstream has no provider plugin point that reaches routing, and
a plugin executor would have to reimplement Chat Completions translation and
streaming. A dedicated top-level provider type touches about a dozen upstream
files (config schema, the v8 layout, the synthesizer, the watcher diff, model
registration) and loses dashboard editing. Wrapping the OpenAI-compatible
executor for one entry name keeps upstream edits to these lines:

| File | Edit |
| --- | --- |
| `sdk/cliproxy/service_executors.go` | bind the Go executor for the entry; unbind it on removal |
| `sdk/cliproxy/service_models.go` | add the catalog to the entry's models |
| `sdk/cliproxy/service_lifecycle.go` | start the catalog refresh |
| `sdk/cliproxy/auth/quota_signals.go` | record `X-Opencode-Go-*` signals for Go keys |
| `internal/api/handlers/management/auth_files.go` | append Go keys to the legacy auth-files list |
| `internal/api/handlers/management/api_tools.go` | hand Go keys' api-calls to the Go handler |

## Antigravity through agy

skid serves the `antigravity` provider through Google's own agy CLI, run as an
Agent Client Protocol server (`agy acp --process-per-session`), in place of
upstream's Cloud Code executor (`internal/agy/`,
`internal/runtime/executor/agy_executor.go`). agy holds and refreshes its own
Google login and makes every call to Google itself; skid never sees a token and
sends no request to Google. The design follows
[missuo/agy2api](https://github.com/missuo/agy2api) (MIT).

- **Accounts.** Each login is an agy account with its own HOME under
  `<auth-dir>/../agy/accounts/<name>/home` (`SKID_AGY_HOME` overrides the
  root; `SKID_AGY_PATH` the binary, else `agy` or `antigravity` on `PATH`).
  The auth record, `antigravity-agy-<email>.json`, holds only
  `{"type":"antigravity","agy_account":"<name>","email":...}`. One `agy acp`
  process runs per account, started on first use and stopped after 30 idle
  minutes; it gets only `HOME`, `PATH`, `LANG` (plus `SSL_CERT_FILE`,
  `NIX_SSL_CERT_FILE` and `TMPDIR` when set), so nothing can point it back
  at skid. Up to four sessions per account (each an agy worker of about 250 MB).
- **Sign-in.** The dashboard's OAuth login for Antigravity (`/v8/management/oauth/auth-url?provider=antigravity`,
  `/v0/management/antigravity-auth-url`) runs `agy acp --login` and returns
  agy's Google link. Its redirect lands on `antigravity.google`; paste that
  page's URL (or the code) into the dashboard's callback box, and skid hands it
  to agy. `--antigravity-login` runs the same sign-in on a terminal
  (`podman exec -it <container> /CLIProxyAPI/CLIProxyAPI --config <config> --antigravity-login`).
- **Requests.** The executor translates any client format to a Gemini request
  and back, as `gemini_executor` does. The Gemini request becomes an ACP
  session: the system instruction goes, unchanged, into
  `_meta.antigravity.systemPrompt.append` (after it skid adds a short note on
  which tools exist; it never edits or removes the client's prompt), the
  history into the prompt, and function declarations into a loopback MCP server
  (`127.0.0.1`, random port, bearer secret) that agy calls as
  `mcp_client_<name>`. agy's built-in tools are refused at its permission
  prompt; the workspace is an empty placeholder.
- **Sessions.** A request continues a session when its turns start with what
  the session has already seen (a SHA-256 digest over the turns; tool calls by
  name, since translators mint their own call IDs), it comes from the same
  client key, and its system prompt and tools are the same. Otherwise a new
  session opens with the history replayed as one text block. A client tool call
  ends the client's round with a Gemini `functionCall`; the next request's
  `functionResponse` resumes the same agy turn. A call left unanswered for 15
  minutes is dropped.
- **Models** are the ones agy's `session/new` lists for the account
  (`sdk/cliproxy/service_agy.go`), with the embedded catalog's metadata where it
  knows the ID. A requested effort picks the matching variant
  (`gemini-4-neon-xhigh`), as upstream's executor did.
- **Errors.** agy reports quota as a first message starting with a warning
  sign; skid holds it back and returns a 429 with a 10-minute retry-after, so
  the conductor cools that model on that login. A missing login is a 503.
  Usage comes from the result of each `session/prompt`; a round that ends on a
  tool call reports none until the turn finishes. Token counting is an estimate
  (four characters a token).
- **What no longer runs:** upstream's Cloud Code executor, its OAuth flow and
  token refresh (the refresh hook is a no-op), `fetchAvailableModels` probes, the Antigravity version feed,
  and `api-call` with an Antigravity login. Logins from before this change
  (with `access_token`) answer 401 and serve no models; sign in again.

Upstream code touched, each a short `if agyBackend` gate, so the old code
stays in the tree and daily merges stay clean. `agyBackend` is always on when
skid runs; in the two packages that own it, a test-only `init`
(`agy_testmain_test.go`) turns it off, so upstream's own tests keep testing the
Cloud Code code they were written for, and agy's tests turn it back on:

| File | Edit |
| --- | --- |
| `sdk/cliproxy/service_executors.go` | register `AgyExecutor` for `antigravity` |
| `sdk/cliproxy/service_models.go` | Antigravity models from agy |
| `sdk/cliproxy/antigravity_models.go` | no `fetchAvailableModels` probe |
| `sdk/cliproxy/service_lifecycle.go` | no model refresh loop, no version feed, close agy on shutdown |
| `internal/api/handlers/management/auth_files_provider_oauth.go` | sign-in through agy (both routes) |
| `internal/api/handlers/management/api_tools.go` | `api-call` lends no Antigravity token |
| `internal/cmd/antigravity_login.go` | `--antigravity-login` through agy |

`sdk/cliproxy/service_agy_test.go` fails if the switch or a merge brings back
the Cloud Code executor. The conductor still schedules Antigravity refreshes;
`AgyExecutor.Refresh` does nothing, since agy refreshes its own login.

## Updating

skid takes upstream by merging an upstream release tag into `main`, not by
rebasing (Daniel, 2026-11-12). A sync lands as a pull request merged with
**Create a merge commit**, never squash or rebase: a squash would drop
upstream's history from `main`, and the next merge would replay every
conflict again. Feature pull requests still squash. The fork's own commits
stay as they are, and `git diff <upstream-tag> main` shows the whole fork.

```bash
git fetch --no-tags upstream main
git fetch --no-tags upstream tag v<upstream>      # never push upstream tags here
git switch -c sync/upstream-v<upstream> origin/main
git merge --no-ff -m "chore(upstream): merge CLIProxyAPI v<upstream>" v<upstream>
go build ./...
go test ./sdk/cliproxy/... ./sdk/api/... ./internal/api/... ./internal/config/... ./internal/setup/... ./internal/skidusers/... ./internal/opencodego/...
go test -run OpenCodeGo ./internal/runtime/executor/
```

Fix what the merge breaks in a separate commit on the same branch, so the
merge commit stays upstream's. Once the pull request merges, tag the commit
you deploy, so the image's version reads from it and deployments pinned to it
can still fetch it: `git tag v<upstream>-skid.<n> <commit> && git push origin
v<upstream>-skid.<n>`.

Known upstream failure: `TestServerResponsesWebsocketReauthorizesEachTurn` in
`internal/api` fails on unmodified v8.0.67 too (its temp directory is still
being written when cleanup runs), so it does not block a sync. Outside the
test set above, some `internal/runtime/executor` and `internal/pluginhost`
upstream tests failed now and then on the v8.1.4 merge when the whole package
ran under load, and passed 20 runs out of 20 on their own, on the merge and on
unmodified v8.1.4: `TestAntigravityManagerExecuteAndStream_ToppedUpCreditsRecoverDuringQuotaCooldown`,
`TestAntigravityThinkingGroupsReviewGenericFeedback`,
`TestHomeExecutorDispatchLifecycleRejections` and
`TestAIStudioExecutorClaudeMalformedFunctionCallCancelAfterErrorRecordsConductorFailure`
(the last one fails the same way on unmodified v8.1.4). skid's code does not
reach them. Rerun the package before treating one as a regression. The three
executor tests that failed on v8.1.3 pass since v8.1.4. On the v8.1.7 merge
the whole `go test ./...` passed in one run, these tests included. Daniel's
server has no Go toolchain, so the sync task runs the tests in the
`golang:1.26-bookworm` image.

GitHub Actions are enabled on this repository for two workflows only:
`upstream-sync` (below) and `setup-ps1-windows` (`.github/workflows/setup-ps1-windows.yml`), which runs
the served `/setup.ps1` on a Windows runner under Windows PowerShell 5.1 and
PowerShell 7 against stub CLIs, a mock skid and fake keys
(`internal/setup/setup_powershell_test.go`; the same test runs locally with
`pwsh`). Upstream's six workflows are disabled one by one (`gh workflow
disable <name>`). They publish Docker Hub images and releases on tag pushes,
and two rewrite pull requests (retarget to `dev`, close on `AGENTS.md`
changes), so never push upstream tags here and never enable one of them. After
a merge from upstream, check that a workflow it adds or renames is disabled;
`upstream-sync` also disables any other active workflow on every run.

### Daily sync

`upstream-sync` (`.github/workflows/upstream-sync.yml`) runs every morning
at 07:17 in Ho Chi Minh City, and on demand (`gh workflow run upstream-sync
[-f tag=v<upstream>]`). It merges upstream's latest release into
`sync/upstream-v<upstream>`, runs the build and the tests above, and opens a
pull request labelled `upstream-sync`, closing any older sync still open. When
the merge conflicts, or changes upstream's workflow files (the Actions token
may not push those), it opens an issue with that label instead. It does
nothing when `main` already has the release or the release already has a pull
request or issue. The tag is fetched into `refs/upstream/`, never into
`refs/tags/`.

At 08:30 a scheduled T3 task on Daniel's server takes the open sync over: it
merges an issue's release by hand, reviews the merge with the council,
merges the pull request with a merge commit, tags it, then builds, rolls out
and pins the image through the factory repository (its `docs/cliproxyapi.md`,
"Update").
