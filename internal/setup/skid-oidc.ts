/**
 * skid-oidc: OpenCode companion plugin that injects a fresh Kanidm OIDC Bearer
 * token into every request for the `skid` provider and refreshes on expiry or 401.
 *
 * Reads and updates ~/.config/skid/oidc-tokens.json (written by `skid-auth login`)
 * in-process with zero subprocesses. Works on Linux, macOS, and Windows.
 */
import { Plugin, Provider } from "@opencode/plugin/effect";
import { Effect } from "effect";
import { execFile } from "node:child_process";
import { readFileSync } from "node:fs";
import { homedir, hostname, release, type as osType } from "node:os";
import { join } from "node:path";

interface MachineInfo {
  id?: string;
  label?: string;
  kind?: string;
  os?: string;
}

interface TokenData {
  auth_mode?: string;
  device_key?: string;
  key_id?: string;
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
const machineFile = () => join(configRoot(), "skid", "machine.json");

let cachedMachine: MachineInfo | null = null;

function getMachineInfo(): MachineInfo {
  if (cachedMachine) return cachedMachine;
  try {
    cachedMachine = JSON.parse(readFileSync(machineFile(), "utf8")) as MachineInfo;
    return cachedMachine;
  } catch {
    cachedMachine = {
      label: hostname(),
      os: `${osType()} ${release()}`.trim(),
    };
    return cachedMachine;
  }
}

let inFlightRefresh: Promise<string | undefined> | null = null;

function readTokens(): TokenData | undefined {
  try {
    return JSON.parse(readFileSync(tokenFile(), "utf8")) as TokenData;
  } catch {
    return undefined;
  }
}

// Legacy OIDC refresh delegates to skid-auth so all token-file writes share
// skid-auth's OS lock (flock on POSIX, named Mutex on Windows) and cannot
// overwrite a concurrent `login` device key.
function refreshViaAuthHelper(forceRefresh: boolean): Promise<string | undefined> {
  return new Promise((resolve) => {
    const cmd = process.platform === "win32" ? "powershell" : join(homedir(), ".local", "bin", "skid-auth");
    const args =
      process.platform === "win32"
        ? [
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            join(configRoot(), "skid", "skid-auth.ps1"),
            "token",
            ...(forceRefresh ? ["-ForceRefresh"] : []),
          ]
        : ["token", ...(forceRefresh ? ["--force-refresh"] : [])];
    execFile(cmd, args, { timeout: 30_000, windowsHide: true }, (err, stdout) => {
      if (err) {
        const fresh = readTokens();
        resolve(fresh?.device_key);
        return;
      }
      const token = stdout.trim();
      resolve(token || readTokens()?.device_key);
    });
  });
}

async function getAccessToken(forceRefresh = false): Promise<string | undefined> {
  const data = readTokens();
  if (!data) return undefined;
  if (data.device_key) {
    return data.device_key;
  }
  const now = Date.now() / 1000;
  if (!forceRefresh && data.access_token && typeof data.expires_at === "number" && now < data.expires_at - 60) {
    return data.access_token;
  }
  if (!inFlightRefresh) {
    inFlightRefresh = refreshViaAuthHelper(forceRefresh).finally(() => {
      inFlightRefresh = null;
    });
  }
  return inFlightRefresh;
}

export default Plugin.define({
  id: "skid-oidc",
  effect: Effect.fn("skid-oidc")(function* (ctx) {
    const providerID = Provider.ID.make("skid");
    let lastSentToken: string | undefined;
    yield* ctx.session.hook(
      "http.request",
      (u) =>
        Effect.promise(async () => {
          const token = await getAccessToken(false);
          if (token) {
            lastSentToken = token;
            u.request.headers.set("authorization", `Bearer ${token}`);
            const m = getMachineInfo();
            if (m.id) u.request.headers.set("x-skid-machine-id", m.id);
            if (m.label) u.request.headers.set("x-skid-machine", m.label);
            if (m.os) u.request.headers.set("x-skid-os", m.os);
            if (m.kind) u.request.headers.set("x-skid-machine-kind", m.kind);
          }
        }),
      { providerID },
    );
    yield* ctx.session.hook(
      "retry",
      (u) =>
        Effect.promise(async () => {
          if (u.error.status !== 401 || u.attempt !== 1) return;
          const current = readTokens();
          if (current?.device_key) {
            if (lastSentToken && current.device_key !== lastSentToken) {
              u.decision = { retry: true, delay: 0 };
            }
            return;
          }
          const token = await getAccessToken(true);
          if (token) {
            u.decision = { retry: true, delay: 0 };
          }
        }),
      { providerID },
    );
  }),
});
