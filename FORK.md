# skid

A thin fork of [router-for-me/CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI).
It adds one routing strategy and per-client-key model scopes, and nothing else,
so it rebases onto upstream cleanly.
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
  `sdk/api/handlers/model_scope.go`): limits what each client key can list and
  call, so each coding CLI sees only its own family of models and the Claude
  subscription is reachable only from Claude Code. Each rule names client keys
  by pattern, so a key minted as `sk-skid-<machine>-<cli>-<hex>` picks up its
  scope from its name. The first rule that matches wins, and a key no rule
  matches keeps full access:

  ```yaml
  access:
    model-scopes:
      - keys: ["sk-skid-*-claude-*"]
        providers: ["anthropic"]           # provider or owned_by
      - keys: ["sk-skid-*-codex-*"]
        providers: ["openai"]
        models: ["gpt-*", "codex-*"]       # model ID globs
      - keys: ["*"]                        # everyone else: not the Claude subscription
        excluded-providers: ["anthropic", "claude"]  # owner and provider
  ```

  A scoped key sees only in-scope models in every listing (OpenAI and
  Anthropic `/v1/models`, the Codex catalog, Gemini `/v1beta/models`, and the
  single-model lookups). Every generation path (Chat Completions, Responses and
  its websocket, compaction, Messages and token counting, Gemini, images,
  videos, speech) narrows the request to the providers its scope allows. When
  none remain, it refuses the request the way the called API refuses a model
  the caller cannot use, so each client shows its own native error: OpenAI's
  404 `model_not_found` (a websocket error event on the Responses websocket),
  Anthropic's 404 `not_found_error`, Google's 404 `NOT_FOUND`, and, for keys
  scoped to `opencode-go`, OpenCode Go's 400 "Model is unavailable". A model that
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
go test ./sdk/cliproxy/... ./sdk/api/... ./internal/api/... ./internal/config/...
git push --force-with-lease origin main
```

GitHub Actions are disabled on this repository. Upstream's workflows publish
Docker Hub images and releases on tag pushes, so never push upstream tags here
and never enable Actions.
