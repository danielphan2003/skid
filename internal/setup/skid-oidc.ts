/**
 * skid-oidc: OpenCode companion plugin that injects a fresh Kanidm OIDC Bearer
 * token into every request for the `skid` provider and refreshes on expiry or 401.
 *
 * Reads and updates ~/.config/skid/oidc-tokens.json (written by `skid-auth login`)
 * in-process with zero subprocesses. Works on Linux, macOS, and Windows.
 */
import { Plugin, Provider } from "@opencode/plugin/effect";
import { Effect } from "effect";
import { chmodSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

interface TokenData {
  upstream?: string;
  issuer?: string;
  client_id?: string;
  token_endpoint?: string;
  access_token?: string;
  refresh_token?: string;
  expires_at?: number;
}

const configRoot = () =>
  process.platform !== "win32" && process.env.XDG_CONFIG_HOME
    ? process.env.XDG_CONFIG_HOME
    : join(homedir(), ".config");

const tokenFile = () => join(configRoot(), "skid", "oidc-tokens.json");
const accessTokenFile = () => join(configRoot(), "skid", "oidc-access-token");

let inFlightRefresh: Promise<string | undefined> | null = null;

function readTokens(): TokenData | undefined {
  try {
    return JSON.parse(readFileSync(tokenFile(), "utf8")) as TokenData;
  } catch {
    return undefined;
  }
}

function writePrivate(path: string, content: string): void {
  mkdirSync(dirname(path), { recursive: true });
  const tmp = `${path}.tmp`;
  writeFileSync(tmp, content, { encoding: "utf8", mode: 0o600 });
  if (process.platform !== "win32") {
    try {
      chmodSync(tmp, 0o600);
    } catch {
      // ignore
    }
  }
  renameSync(tmp, path);
}

async function refreshTokens(data: TokenData): Promise<string | undefined> {
  if (!data.token_endpoint || !data.client_id || !data.refresh_token) {
    return data.access_token;
  }
  const body = new URLSearchParams({
    grant_type: "refresh_token",
    client_id: data.client_id,
    refresh_token: data.refresh_token,
  });
  const resp = await fetch(data.token_endpoint, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body,
  });
  if (!resp.ok) return undefined;
  const tok = (await resp.json()) as {
    access_token?: string;
    refresh_token?: string;
    expires_in?: number;
  };
  if (!tok.access_token) return undefined;
  const updated: TokenData = {
    ...data,
    access_token: tok.access_token,
    refresh_token: tok.refresh_token || data.refresh_token,
    expires_at: Date.now() / 1000 + Number(tok.expires_in ?? 300),
  };
  try {
    writePrivate(tokenFile(), JSON.stringify(updated, null, 2) + "\n");
    writePrivate(accessTokenFile(), updated.access_token + "\n");
  } catch {
    // non-fatal if disk write fails; in-memory token still works
  }
  return updated.access_token;
}

async function getAccessToken(forceRefresh = false): Promise<string | undefined> {
  const data = readTokens();
  if (!data) return undefined;
  const now = Date.now() / 1000;
  if (!forceRefresh && data.access_token && typeof data.expires_at === "number" && now < data.expires_at - 60) {
    return data.access_token;
  }
  if (!inFlightRefresh) {
    inFlightRefresh = refreshTokens(data).finally(() => {
      inFlightRefresh = null;
    });
  }
  return inFlightRefresh;
}

export default Plugin.define({
  id: "skid-oidc",
  effect: Effect.fn("skid-oidc")(function* (ctx) {
    const providerID = Provider.ID.make("skid");
    yield* ctx.session.hook(
      "http.request",
      (u) =>
        Effect.promise(async () => {
          const token = await getAccessToken(false);
          if (token) {
            u.request.headers.set("authorization", `Bearer ${token}`);
          }
        }),
      { providerID },
    );
    yield* ctx.session.hook(
      "retry",
      (u) =>
        Effect.promise(async () => {
          if (u.error.status !== 401 || u.attempt !== 1) return;
          const token = await getAccessToken(true);
          if (token) {
            u.decision = { retry: true, delay: 0 };
          }
        }),
      { providerID },
    );
  }),
});
