#!/usr/bin/env python3
"""Local OIDC-authenticating proxy for skid LLM API routes.

Authenticates to the skid server's OIDC identity provider using PKCE S256,
caches refresh tokens in ~/.config/skid/oidc-tokens.json (0600), and runs a
local reverse proxy on 127.0.0.1:8318 that injects fresh Bearer tokens into
every upstream HTTP and WebSocket request.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import http.client
import http.server
import json
import os
import platform
import secrets
import select
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from pathlib import Path

if os.name != "nt":
    import fcntl

CONFIG_DIR = Path(os.environ.get("XDG_CONFIG_HOME") or (Path.home() / ".config")) / "skid"
TOKEN_FILE = CONFIG_DIR / "oidc-tokens.json"
TOKEN_LOCK_FILE = CONFIG_DIR / "oidc-tokens.lock"
ACCESS_TOKEN_FILE = CONFIG_DIR / "oidc-access-token"
MACHINE_FILE = CONFIG_DIR / "machine.json"
HOP_HEADERS = frozenset({
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
})
AUTH_HEADERS = frozenset({"authorization", "x-api-key", "x-goog-api-key"})


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def http_json(url: str, data: dict[str, str] | None = None, headers: dict[str, str] | None = None) -> dict:
    body = urllib.parse.urlencode(data).encode("utf-8") if data is not None else None
    hdrs = dict(headers or {})
    if body is not None:
        hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
    req = urllib.request.Request(url, data=body, headers=hdrs)
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def discover(upstream: str) -> dict[str, str]:
    cfg = http_json(upstream.rstrip("/") + "/v1/skid/auth/oidc/config")
    if not cfg.get("cli_enabled") or not cfg.get("cli_issuer") or not cfg.get("cli_client_id"):
        raise RuntimeError(f"{upstream} does not have OIDC CLI authentication enabled")
    issuer = cfg["cli_issuer"].rstrip("/")
    doc = http_json(issuer + "/.well-known/openid-configuration")
    return {
        "upstream": upstream.rstrip("/"),
        "issuer": issuer,
        "client_id": cfg["cli_client_id"],
        "authorization_endpoint": doc["authorization_endpoint"],
        "token_endpoint": doc["token_endpoint"],
    }


@contextlib.contextmanager
def token_file_lock():
    if os.name == "nt":
        yield
        return
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(CONFIG_DIR, 0o700)
    fd = os.open(TOKEN_LOCK_FILE, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _write_private(path: Path, text: str) -> None:
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    if os.name == "nt":
        tmp.write_text(text, encoding="utf-8")
    else:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
    os.replace(tmp, path)


def load_machine_info() -> dict[str, str]:
    try:
        data = json.loads(MACHINE_FILE.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return {k: str(v) for k, v in data.items() if v}
    except OSError:
        pass
    except ValueError:
        pass
    return {
        "label": platform.node()[:80],
        "os": f"{platform.system()} {platform.release()}".strip()[:80],
    }


def report_machine(upstream: str, access_token: str) -> None:
    info = load_machine_info()
    if not info.get("id"):
        id_file = CONFIG_DIR / "machine-id"
        try:
            mid = id_file.read_text(encoding="utf-8").strip()
        except OSError:
            mid = "m_" + secrets.token_hex(8)
            try:
                CONFIG_DIR.mkdir(parents=True, exist_ok=True)
                _write_private(id_file, mid + "\n")
            except OSError:
                pass
        info["id"] = mid
    req = urllib.request.Request(
        upstream.rstrip("/") + "/v1/skid/oidc/machine",
        data=json.dumps(info).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {access_token}",
            "Content-Type": "application/json",
            "User-Agent": f"skid-auth/1 ({platform.system()} {platform.machine()})",
        },
        method="PUT",
    )
    try:
        with urllib.request.urlopen(req, timeout=10):
            pass
    except Exception:
        pass


def save_tokens(data: dict) -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        os.chmod(CONFIG_DIR, 0o700)
    _write_private(TOKEN_FILE, json.dumps(data, indent=2) + "\n")
    bearer = data.get("device_key") or data.get("access_token")
    if bearer:
        _write_private(ACCESS_TOKEN_FILE, bearer + "\n")


_notify_lock = threading.Lock()
_last_notify_at = 0.0
_NOTIFY_COOLDOWN_SECONDS = 900.0


def notify_reauth(title: str, message: str) -> None:
    global _last_notify_at
    now = time.time()
    with _notify_lock:
        if now - _last_notify_at < _NOTIFY_COOLDOWN_SECONDS:
            return
        _last_notify_at = now
    print(f"skid-oidc-proxy: {title}: {message}", file=sys.stderr)
    try:
        if sys.platform == "darwin":
            safe_t = title.replace("\\", "\\\\").replace('"', '\\"')
            safe_m = message.replace("\\", "\\\\").replace('"', '\\"')
            subprocess.Popen(
                ["osascript", "-e", f'display notification "{safe_m}" with title "{safe_t}"'],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        elif os.name != "nt":
            subprocess.Popen(
                ["notify-send", "-a", "skid-auth", title, message],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
    except OSError:
        pass


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"unexpected redirect ({code})", headers, fp)


_no_redirect_opener = urllib.request.build_opener(_NoRedirectHandler())


def _is_allowed_proxy_path(method: str, raw_path: str) -> bool:
    path = urllib.parse.urlsplit(raw_path).path
    low = path.lower()
    if "%" in low or "\\" in path or "/../" in path or path.endswith("/.."):
        return False
    norm = "/" + path.strip("/")
    m = method.upper()
    if m == "OPTIONS":
        return False
    allowed_exact = {
        "/quota",
        "/v1/models",
        "/v1/responses",
        "/v1/responses/compact",
        "/backend-api/codex/responses",
        "/backend-api/codex/responses/compact",
        "/v1beta/models",
        "/v1beta/interactions",
        "/v1/chat/completions",
        "/v1/completions",
        "/v1/images/generations",
        "/v1/images/edits",
        "/v1/audio/speech",
        "/v1/tts",
        "/v1/messages",
        "/v1/messages/count_tokens",
        "/coding-agent/v1/models",
        "/coding-agent/v1/credits",
        "/v4/ai/language-model",
    }
    if norm in allowed_exact:
        return True
    for prefix in ("/v1/models/", "/v1beta/models/"):
        if norm.startswith(prefix) and len(norm) > len(prefix):
            return True
    return False


def _short_error(body: str, fallback: str) -> str:
    body = body.strip()
    if body:
        try:
            obj = json.loads(body)
            if isinstance(obj, dict) and isinstance(obj.get("error"), str):
                return obj["error"][:300]
        except ValueError:
            pass
        return body[:300]
    return fallback


def exchange_cli_key(upstream: str, code: str, code_verifier: str, redirect_uri: str) -> dict | None:
    payload = dict(load_machine_info())
    payload.update({
        "code": code,
        "code_verifier": code_verifier,
        "redirect_uri": redirect_uri,
    })
    req = urllib.request.Request(
        upstream.rstrip("/") + "/v1/skid/auth/oidc/cli-key",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "User-Agent": f"skid-auth/1 ({platform.system()} {platform.machine()})",
        },
        method="POST",
    )
    try:
        with _no_redirect_opener.open(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"failed to mint persistent CLI key (HTTP {exc.code}): {_short_error(body, exc.reason)}") from exc
    secret = data.get("secret") if isinstance(data, dict) else None
    if not isinstance(secret, str) or not secret.startswith("sk-skid-u-"):
        raise RuntimeError("server returned malformed CLI key response")
    return data


def load_tokens() -> dict:
    if not TOKEN_FILE.exists():
        raise RuntimeError(f"not signed in ({TOKEN_FILE} not found); run 'skid-auth login'")
    return json.loads(TOKEN_FILE.read_text(encoding="utf-8"))


def open_browser(url: str) -> None:
    if os.name == "nt":
        try:
            webbrowser.open(url)
            return
        except Exception:
            return
    for cmd in (["xdg-open", url], ["open", url]):
        try:
            subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return
        except OSError:
            continue
    try:
        webbrowser.open(url)
    except Exception:
        pass


def cmd_login(upstream: str) -> None:
    meta = discover(upstream)
    verifier = b64url(secrets.token_bytes(32))
    challenge = b64url(hashlib.sha256(verifier.encode("ascii")).digest())
    state = b64url(secrets.token_bytes(24))

    result: dict[str, str] = {}
    done = threading.Event()

    class CallbackHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path != "/callback":
                self.send_response(404)
                self.end_headers()
                return
            q = urllib.parse.parse_qs(parsed.query)
            if q.get("state", [""])[0] != state:
                result["error"] = "state mismatch"
            elif "error" in q:
                result["error"] = q["error"][0]
            elif "code" in q:
                result["code"] = q["code"][0]
            else:
                result["error"] = "missing authorization code"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            msg = "Signed in to skid. You can close this tab." if "code" in result else f"Sign-in failed: {result.get('error')}"
            self.wfile.write(f"<!doctype html><title>skid</title><p>{msg}</p>".encode("utf-8"))
            done.set()

    httpd = http.server.HTTPServer(("127.0.0.1", 0), CallbackHandler)
    port = httpd.server_address[1]
    redirect_uri = f"http://127.0.0.1:{port}/callback"
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()

    params = urllib.parse.urlencode({
        "response_type": "code",
        "client_id": meta["client_id"],
        "redirect_uri": redirect_uri,
        "scope": "openid profile email groups_name",
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    })
    auth_url = meta["authorization_endpoint"] + "?" + params
    print(f"skid-oidc-proxy: opening browser for sign-in:\n  {auth_url}", file=sys.stderr)
    open_browser(auth_url)

    try:
        if not done.wait(timeout=300):
            raise RuntimeError("timed out waiting for OIDC browser callback")
    finally:
        httpd.shutdown()
        httpd.server_close()

    if "error" in result:
        raise RuntimeError(f"OIDC sign-in failed: {result['error']}")

    device_resp = exchange_cli_key(meta["upstream"], result["code"], verifier, redirect_uri)
    if device_resp is not None:
        key_obj = device_resp.get("key") or {}
        key_id = key_obj.get("id", "")
        with token_file_lock():
            save_tokens({
                "auth_mode": "device_key",
                "upstream": meta["upstream"],
                "key_id": key_id,
                "device_key": device_resp["secret"],
            })
        print(
            f"skid-oidc-proxy: signed in and saved persistent device key ({key_id or 'unknown'}) to {TOKEN_FILE}. "
            f"Revoke anytime at {meta['upstream'].rstrip('/')}/management.html#/account",
            file=sys.stderr,
        )
        return

    tok = http_json(meta["token_endpoint"], data={
        "grant_type": "authorization_code",
        "client_id": meta["client_id"],
        "code": result["code"],
        "redirect_uri": redirect_uri,
        "code_verifier": verifier,
    })
    if not tok.get("access_token"):
        raise RuntimeError("token endpoint did not return access_token")

    now = time.time()
    with token_file_lock():
        save_tokens({
            "upstream": meta["upstream"],
            "issuer": meta["issuer"],
            "client_id": meta["client_id"],
            "token_endpoint": meta["token_endpoint"],
            "access_token": tok["access_token"],
            "refresh_token": tok.get("refresh_token", ""),
            "expires_at": now + float(tok.get("expires_in", 300)),
        })
    report_machine(meta["upstream"], tok["access_token"])
    print("skid-oidc-proxy: signed in and saved tokens to", TOKEN_FILE, file=sys.stderr)


class TokenManager:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._data: dict | None = None

    def get_token(self, force_refresh: bool = False, failed_token: str = "") -> tuple[str, str]:
        with self._lock, token_file_lock():
            self._data = load_tokens()
            if self._data.get("device_key"):
                return self._data["device_key"], self._data["upstream"]
            now = time.time()
            if not force_refresh and self._data.get("access_token") and now < float(self._data.get("expires_at", 0)) - 60:
                return self._data["access_token"], self._data["upstream"]
            if force_refresh and failed_token and self._data.get("access_token") and self._data["access_token"] != failed_token:
                return self._data["access_token"], self._data["upstream"]
            refresh = self._data.get("refresh_token", "")
            if not refresh:
                if not force_refresh and self._data.get("access_token") and now < float(self._data.get("expires_at", 0)):
                    return self._data["access_token"], self._data["upstream"]
                raise RuntimeError("access token expired and no refresh token available; run 'skid-auth login'")
            try:
                tok = http_json(self._data["token_endpoint"], data={
                    "grant_type": "refresh_token",
                    "client_id": self._data["client_id"],
                    "refresh_token": refresh,
                })
            except urllib.error.HTTPError as exc:
                if exc.code in (400, 401):
                    up = self._data.get("upstream") or "<skid-url>"
                    notify_reauth("skid sign-in required", f"Session expired. Run: skid-auth login --upstream {up}")
                    raise RuntimeError(f"OIDC refresh token was rejected or revoked (HTTP {exc.code}); run 'skid-auth login --upstream {up}'") from exc
                raise
            self._data["access_token"] = tok["access_token"]
            if tok.get("refresh_token"):
                self._data["refresh_token"] = tok["refresh_token"]
            self._data["expires_at"] = time.time() + float(tok.get("expires_in", 300))
            save_tokens(self._data)
            return self._data["access_token"], self._data["upstream"]


class _ChunkedBodyParser:
    """Incrementally parses HTTP/1.1 chunked framing for response inspection."""

    def __init__(self, max_decoded: int = 4096) -> None:
        self._buf = bytearray()
        self._state = "size"
        self._remaining = 0
        self._max_decoded = max_decoded
        self.decoded = bytearray()
        self.done = False

    def feed(self, data: bytes) -> None:
        if self.done or not data:
            return
        self._buf.extend(data)
        while not self.done:
            if self._state == "size":
                eol = self._buf.find(b"\r\n")
                if eol < 0:
                    return
                raw_size = bytes(self._buf[:eol]).split(b";", 1)[0].strip()
                del self._buf[:eol + 2]
                try:
                    csize = int(raw_size, 16)
                except ValueError:
                    self.done = True
                    return
                if csize == 0:
                    self._state = "trailers"
                else:
                    self._remaining = csize
                    self._state = "data"
            elif self._state == "data":
                if not self._buf:
                    return
                take = min(self._remaining, len(self._buf))
                chunk = bytes(self._buf[:take])
                del self._buf[:take]
                self._remaining -= take
                if len(self.decoded) < self._max_decoded:
                    self.decoded.extend(chunk[:self._max_decoded - len(self.decoded)])
                if self._remaining == 0:
                    self._state = "crlf"
            elif self._state == "crlf":
                if len(self._buf) < 2:
                    return
                if self._buf[:2] != b"\r\n":
                    self.done = True
                    return
                del self._buf[:2]
                self._state = "size"
            elif self._state == "trailers":
                if self._buf.startswith(b"\r\n"):
                    del self._buf[:2]
                    self.done = True
                    return
                eol = self._buf.find(b"\r\n")
                if eol < 0:
                    return
                del self._buf[:eol + 2]


def make_handler(tokens: TokenManager, upstream_override: str | None) -> type[http.server.BaseHTTPRequestHandler]:
    ssl_ctx = ssl.create_default_context()

    class ProxyHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: object) -> None:
            return

        def _handle(self) -> None:
            if self.path == "/healthz":
                body = b"ok\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if not _is_allowed_proxy_path(self.command, self.path):
                err = json.dumps({"error": {"message": "skid-oidc-proxy: route not allowed"}}).encode("utf-8")
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(err)))
                self.end_headers()
                self.wfile.write(err)
                return

            if self.headers.get("Upgrade", "").lower() == "websocket":
                self._proxy_websocket()
                return

            body = None
            cl = self.headers.get("Content-Length")
            if cl is not None:
                body = self.rfile.read(int(cl))
            elif self.headers.get("Transfer-Encoding", "").lower() == "chunked":
                chunks = []
                while True:
                    line = self.rfile.readline().strip()
                    size = int(line.split(b";", 1)[0], 16)
                    if size == 0:
                        self.rfile.readline()
                        break
                    chunks.append(self.rfile.read(size))
                    self.rfile.readline()
                body = b"".join(chunks)

            last_token = ""
            for attempt in range(2):
                try:
                    access_token, saved_upstream = tokens.get_token(force_refresh=(attempt == 1), failed_token=last_token)
                    last_token = access_token
                except Exception as exc:
                    err = json.dumps({"error": {"message": f"skid-oidc-proxy: {exc}"}}).encode("utf-8")
                    self.send_response(401)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(err)))
                    self.end_headers()
                    self.wfile.write(err)
                    return

                target = urllib.parse.urlsplit(upstream_override or saved_upstream)
                port = target.port or (443 if target.scheme == "https" else 80)
                conn: http.client.HTTPConnection
                if target.scheme == "https":
                    conn = http.client.HTTPSConnection(target.hostname, port, timeout=600, context=ssl_ctx)
                else:
                    conn = http.client.HTTPConnection(target.hostname, port, timeout=600)

                out_headers: dict[str, str] = {}
                for k, v in self.headers.items():
                    kl = k.lower()
                    if kl in HOP_HEADERS or kl in AUTH_HEADERS or kl == "host" or kl == "content-length":
                        continue
                    out_headers[k] = v
                out_headers["Authorization"] = f"Bearer {access_token}"
                machine_info = load_machine_info()
                if machine_info.get("id"):
                    out_headers["X-Skid-Machine-Id"] = str(machine_info["id"])
                if machine_info.get("label"):
                    out_headers["X-Skid-Machine"] = str(machine_info["label"])
                if machine_info.get("os"):
                    out_headers["X-Skid-OS"] = str(machine_info["os"])
                if machine_info.get("kind"):
                    out_headers["X-Skid-Machine-Kind"] = str(machine_info["kind"])
                if body is not None:
                    out_headers["Content-Length"] = str(len(body))

                req_path = (target.path.rstrip("/") + self.path) if target.path else self.path
                try:
                    conn.request(self.command, req_path, body=body, headers=out_headers)
                    resp = conn.getresponse()
                except Exception as exc:
                    conn.close()
                    err = json.dumps({"error": {"message": f"skid-oidc-proxy upstream error: {exc}"}}).encode("utf-8")
                    self.send_response(502)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(err)))
                    self.end_headers()
                    self.wfile.write(err)
                    return

                is_device_key = getattr(tokens, "refreshable", True) and access_token.startswith("sk-skid-u-")
                if resp.status == 401 and attempt == 0 and getattr(tokens, "refreshable", True) and not is_device_key:
                    resp.read()
                    conn.close()
                    continue
                if is_device_key and resp.status == 401:
                    up = (upstream_override or saved_upstream).rstrip("/")
                    notify_reauth(
                        "skid sign-in required",
                        f"Device key was rejected. Run: skid-auth login --upstream {up}",
                    )

                self.send_response(resp.status, resp.reason)
                has_len = False
                is_chunked = False
                for k, v in resp.getheaders():
                    kl = k.lower()
                    if kl in HOP_HEADERS:
                        if kl == "transfer-encoding" and "chunked" in v.lower():
                            is_chunked = True
                        continue
                    if kl == "content-length":
                        has_len = True
                    self.send_header(k, v)
                if not has_len:
                    self.send_header("Transfer-Encoding", "chunked")
                    is_chunked = True
                self.end_headers()

                try:
                    def _emit(data: bytes) -> None:
                        if is_chunked and not has_len:
                            self.wfile.write(f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n")
                        else:
                            self.wfile.write(data)
                        self.wfile.flush()

                    if is_device_key and resp.status == 403:
                        buf = bytearray()
                        while len(buf) < 4096:
                            chunk = resp.read1(4096 - len(buf)) if hasattr(resp, "read1") else resp.read(4096 - len(buf))
                            if not chunk:
                                break
                            buf.extend(chunk)
                        if b"API key disabled" in buf or b"OIDC client disabled" in buf:
                            up = (upstream_override or saved_upstream).rstrip("/")
                            notify_reauth(
                                "skid access denied",
                                f"Device key is disabled. Run: skid-auth login --upstream {up}",
                            )
                        if buf:
                            _emit(bytes(buf))

                    while True:
                        chunk = resp.read1(8192) if hasattr(resp, "read1") else resp.read(8192)
                        if not chunk:
                            break
                        _emit(chunk)
                    if is_chunked and not has_len:
                        self.wfile.write(b"0\r\n\r\n")
                        self.wfile.flush()
                finally:
                    conn.close()
                return

        def _proxy_websocket(self) -> None:
            access_token, saved_upstream = tokens.get_token()
            is_device_key = getattr(tokens, "refreshable", True) and access_token.startswith("sk-skid-u-")
            target = urllib.parse.urlsplit(upstream_override or saved_upstream)
            port = target.port or (443 if target.scheme == "https" else 80)
            raw_sock = socket.create_connection((target.hostname, port), timeout=30)
            upstream_sock: socket.socket = (
                ssl_ctx.wrap_socket(raw_sock, server_hostname=target.hostname)
                if target.scheme == "https"
                else raw_sock
            )
            req_path = (target.path.rstrip("/") + self.path) if target.path else self.path
            lines = [f"{self.command} {req_path} HTTP/1.1\r\n", f"Host: {target.netloc}\r\n"]
            for k, v in self.headers.items():
                kl = k.lower()
                if kl in AUTH_HEADERS or kl == "host":
                    continue
                lines.append(f"{k}: {v}\r\n")
            lines.append(f"Authorization: Bearer {access_token}\r\n\r\n")
            upstream_sock.sendall("".join(lines).encode("utf-8"))
            client_sock = self.connection
            try:
                head = bytearray()
                while b"\r\n\r\n" not in head and len(head) < 16384:
                    chunk = upstream_sock.recv(4096)
                    if not chunk:
                        break
                    head.extend(chunk)
                if head:
                    sep = head.find(b"\r\n\r\n")
                    if sep >= 0:
                        raw_headers = bytes(head[:sep])
                        initial_body = bytes(head[sep + 4:])
                    else:
                        raw_headers = bytes(head)
                        initial_body = b""
                    header_lines = raw_headers.decode("latin-1", errors="replace").split("\r\n")
                    first_line = header_lines[0] if header_lines else ""
                    parts = first_line.split(" ", 2)
                    status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
                    if status and status != 101:
                        content_len: int | None = None
                        is_chunked = False
                        for hline in header_lines[1:]:
                            if ":" not in hline:
                                continue
                            hk, hv = hline.split(":", 1)
                            hkl = hk.strip().lower()
                            hvv = hv.strip()
                            if hkl == "content-length" and hvv.isdigit():
                                content_len = int(hvv)
                            elif hkl == "transfer-encoding" and "chunked" in hvv.lower():
                                is_chunked = True
                        client_sock.sendall(raw_headers + (b"\r\n\r\n" if sep >= 0 else b""))
                        inspect = bytearray()
                        chunk_parser = _ChunkedBodyParser(4096) if is_chunked else None
                        remaining = (content_len - len(initial_body)) if content_len is not None else None
                        if initial_body:
                            if chunk_parser is not None:
                                chunk_parser.feed(initial_body)
                            elif len(inspect) < 4096:
                                inspect.extend(initial_body[:4096 - len(inspect)])
                            client_sock.sendall(initial_body)
                        upstream_sock.settimeout(5.0)
                        while True:
                            if remaining is not None and remaining <= 0:
                                break
                            if chunk_parser is not None and chunk_parser.done:
                                break
                            want = min(8192, remaining) if remaining is not None else 8192
                            try:
                                chunk = upstream_sock.recv(want)
                            except OSError:
                                break
                            if not chunk:
                                break
                            if chunk_parser is not None:
                                chunk_parser.feed(chunk)
                            elif len(inspect) < 4096:
                                inspect.extend(chunk[:4096 - len(inspect)])
                            client_sock.sendall(chunk)
                            if remaining is not None:
                                remaining -= len(chunk)
                        if is_device_key and status in (401, 403):
                            up = (upstream_override or saved_upstream).rstrip("/")
                            if status == 401:
                                notify_reauth("skid sign-in required", f"Device key was rejected. Run: skid-auth login --upstream {up}")
                            else:
                                body_check = bytes(chunk_parser.decoded) if chunk_parser is not None else bytes(inspect)
                                if b"API key disabled" in body_check or b"OIDC client disabled" in body_check:
                                    notify_reauth("skid access denied", f"Device key is disabled. Run: skid-auth login --upstream {up}")
                        return
                    client_sock.sendall(bytes(head))
                upstream_sock.settimeout(None)
                while True:
                    rlist, _, _ = select.select([client_sock, upstream_sock], [], [], 60)
                    if not rlist:
                        continue
                    for s in rlist:
                        data = s.recv(16384)
                        if not data:
                            return
                        dst = upstream_sock if s is client_sock else client_sock
                        dst.sendall(data)
            finally:
                upstream_sock.close()

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _handle

    return ProxyHandler


class StaticKeyManager:
    """Reads a static skid client key from disk for loopback proxy mode."""

    refreshable = False

    def __init__(self, key_file: str, upstream: str) -> None:
        self.key_file = Path(key_file)
        self.upstream = upstream

    def get_token(self, force_refresh: bool = False) -> tuple[str, str]:
        del force_refresh
        key = self.key_file.read_text(encoding="utf-8").strip()
        if not key:
            raise RuntimeError(f"empty key file: {self.key_file}")
        return key, self.upstream


def main() -> int:
    parser = argparse.ArgumentParser(prog="skid-oidc-proxy")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_login = sub.add_parser("login", help="Sign in via OIDC PKCE in the browser")
    p_login.add_argument("--upstream", required=True, help="skid base URL (e.g. https://citadel.c-137.me)")

    p_token = sub.add_parser("token", help="Print a fresh OIDC access token")
    p_token.add_argument("--force-refresh", action="store_true", help="Force refresh even if cached token is not expired")

    p_serve = sub.add_parser("serve", help="Run the local OIDC-authenticating reverse proxy")
    p_serve.add_argument("--upstream", default=None, help="Override upstream skid URL")
    p_serve.add_argument("--key-file", default=None, help="Forward requests with a static bearer key file instead of OIDC")
    p_serve.add_argument("--listen", default="127.0.0.1:8318", help="Listen host:port (default 127.0.0.1:8318)")

    args = parser.parse_args()
    if args.cmd == "login":
        cmd_login(args.upstream)
        return 0
    if args.cmd == "token":
        tok, _ = TokenManager().get_token(force_refresh=args.force_refresh)
        print(tok)
        return 0
    if args.cmd == "serve":
        host, port_str = args.listen.rsplit(":", 1)
        if args.key_file:
            if not args.upstream:
                print("skid-oidc-proxy: --upstream is required with --key-file", file=sys.stderr)
                return 2
            mgr = StaticKeyManager(args.key_file, args.upstream)
        else:
            mgr = TokenManager()
        server = http.server.ThreadingHTTPServer((host, int(port_str)), make_handler(mgr, args.upstream))
        print(f"skid-oidc-proxy: listening on http://{host}:{port_str}", file=sys.stderr)
        server.serve_forever()
        return 0
    return 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(0)
    except Exception as exc:
        print(f"skid-oidc-proxy: {exc}", file=sys.stderr)
        raise SystemExit(1)
