# skid

A thin fork of [router-for-me/CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI).
It adds one routing strategy and nothing else, so it rebases onto upstream cleanly.

## What differs from upstream

- `routing.strategy: soonest-reset` (`sdk/cliproxy/auth/selector_soonest_reset.go`):
  routes to the Claude or Codex OAuth credential whose weekly quota resets
  first, so expiring quota is spent before quota that still has days left.
  Credentials whose window is unknown get one request to learn it, in ID order.
  API keys come last. Exhausted credentials are skipped through upstream's normal cooldown.

Everything else in Theo's setup is upstream configuration:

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

```bash
git fetch upstream
git rebase upstream/main
go test ./sdk/cliproxy/...
git push --force-with-lease origin main
```

GitHub Actions are disabled on this repository. Upstream's workflows publish
Docker Hub images and releases on tag pushes, so never push upstream tags here.
