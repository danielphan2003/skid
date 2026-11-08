# skid

A thin fork of [router-for-me/CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI).
It adds one routing strategy, per-client model scopes and a client setup
script, and nothing else, so it rebases onto upstream cleanly.
It follows the multi-account setup Theo describes in
["If you have a Claude sub, watch this"](https://www.youtube.com/watch?v=D8PikZ1KhUo):
spend the quota that resets soonest, keep sessions on one account, and use
websockets for Codex.

## What differs from upstream

- `routing.strategy: soonest-reset` (`sdk/cliproxy/auth/selector_soonest_reset.go`):
  routes to the Claude or Codex OAuth credential whose weekly quota resets
  first, so expiring quota is spent before quota that still has days left.
  Credentials whose window is unknown are routed to in ID order until each one
  answers and reports its window. API keys, other providers, and credentials
  that never report a weekly window come after those, in ID order. Exhausted
  credentials are skipped through upstream's normal cooldown.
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
  its websocket, compaction, Messages and token counting, Gemini, images,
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
  call Codex credentials directly without naming a model, and Home mode, where
  every request resolves to provider `home`, which the registry does not know:
  there a rule that lists `providers` refuses every model and a rule that only
  excludes allows every model, so do not enable Home alongside scopes. The dashboard does not show the rules.

  Upstream code touched: one field in `SDKConfig`, one v8 path mapping in
  `config_v8.go`, the provider-resolution call sites in
  `handlers_execution.go` and `handlers_stream.go`, the catalog writer in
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
    from before its first run, and changes nothing on a rerun.

  With header-picked model scopes, each CLI then sees only its own models.
  The scripts hold no secret. Upstream code touched: one line in
  `server_routes.go`.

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

## Updating

Tag the commit you deploy before you rebase, so deployments pinned to the old
commit can still fetch it:

```bash
git tag v<upstream>-skid.<n> && git push origin v<upstream>-skid.<n>
git fetch upstream
git rebase upstream/main
go test ./sdk/cliproxy/... ./sdk/api/... ./internal/api/... ./internal/config/... ./internal/setup/...
git push --force-with-lease origin main
```

GitHub Actions are disabled on this repository. Upstream's workflows publish
Docker Hub images and releases on tag pushes, so never push upstream tags here
and never enable Actions.
