# -*- coding: utf-8 -*-
"""Pytest fixtures: pravi GNP node daemon na efemernom portu + HTTP klijent.

Svaki test dobija svjež BASE direktorij i svjež proces, pa nema dijeljenog
stanja (lease DB, audit, agents.json). Port je 0 -> OS dodijeli slobodan.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections import deque
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
NODE_PY = ROOT / "gnp_node.py"
# `python -m pytest` already puts the repo root on sys.path; direct `pytest`
# does not. Keep `import gnp_node` working in both cases.
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

TOKENS = {
    "legacy": "tok-legacy-0123456789",
    "admin": "tok-admin-0123456789",
    "worker": "tok-worker-0123456789",
    "viewer": "tok-viewer-0123456789",
    "expired": "tok-expired-0123456789",
}


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def write_policy(base: Path, *, expired: bool = True) -> Path:
    agents = {
        "legacy": {"token_sha256": sha256(TOKENS["legacy"]), "level": "interact",
                   "allow": ["*"]},
        "admin": {"token_sha256": sha256(TOKENS["admin"]), "level": "admin",
                  "allow": ["*"]},
        "worker": {"token_sha256": sha256(TOKENS["worker"]), "level": "interact",
                   "allow": ["*"]},
        "viewer": {"token_sha256": sha256(TOKENS["viewer"]), "level": "view",
                   "allow": ["*"]},
    }
    if expired:
        agents["expired"] = {"token_sha256": sha256(TOKENS["expired"]),
                             "level": "interact", "allow": ["*"],
                             "expires_at": time.time() - 3600}
    path = base / "node_agents.json"
    path.write_text(json.dumps({"agents": agents}, indent=2), encoding="utf-8")
    os.chmod(path, 0o600)
    return path


class Node:
    """Minimalni HTTP(S) klijent za GNP node (urllib, bez zavisnosti)."""

    def __init__(self, port: int, base: Path, scheme: str = "http",
                 ssl_context=None):
        self.port = port
        self.base = base
        self.scheme = scheme
        self.ssl_context = ssl_context
        self.url = "%s://127.0.0.1:%d" % (scheme, port)

    def request(self, method: str, path: str, body=None, *, token: str | None = None,
                headers: dict | None = None, nonce: bool = True, timeout: float = 15.0):
        data = None
        hdrs = dict(headers or {})
        if token is not None:
            hdrs["X-Token"] = token
        if method == "POST":
            hdrs.setdefault("Content-Type", "application/json")
            if nonce:
                hdrs.setdefault("X-Gnp-Ts", str(int(time.time())))
                hdrs.setdefault("X-Gnp-Nonce", uuid.uuid4().hex)
            data = json.dumps(body if body is not None else {}).encode("utf-8")
        req = urllib.request.Request(self.url + path, data=data, method=method,
                                     headers=hdrs)
        try:
            kw = {"timeout": timeout}
            if self.ssl_context is not None:
                kw["context"] = self.ssl_context
            with urllib.request.urlopen(req, **kw) as resp:
                raw = resp.read()
                code = resp.status
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            code = exc.code
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:
            payload = {"raw": raw.decode("utf-8", "replace")}
        return code, payload

    def get(self, path: str, **kw):
        return self.request("GET", path, **kw)

    def post(self, path: str, body=None, **kw):
        return self.request("POST", path, body, **kw)

    @property
    def node_name(self) -> str:
        _, caps = self.get("/caps", token=TOKENS["legacy"])
        return caps["node"]


def _start_node(base: Path, extra_env: dict | None = None,
                args: tuple = ()) -> tuple[subprocess.Popen, int, deque]:
    env = dict(os.environ)
    for key in ("GNP_NODE_TRUST_LOOPBACK", "GNP_NODE_STRICT_AGENTS",
                "GNP_HC_HOST", "GNP_HC_PORT", "GNP_HARNESS_URL", "GNP_JOBS_URL"):
        env.pop(key, None)
    env.update({
        "GNP_NODE_BASE": str(base),
        "GNP_HC_TOKEN": TOKENS["legacy"],
        "GNP_NODE_ADMIN_TOKEN": TOKENS["admin"],
        "GNP_NODE_NAME": "test-node",
        "GNP_TOKEN_FILE": str(base / "no-such-token-file"),
        "PYTHONUNBUFFERED": "1",
    })
    env.update(extra_env or {})
    proc = subprocess.Popen(
        [sys.executable, str(NODE_PY), "--port", "0", "--bind", "127.0.0.1",
         *args],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env,
        cwd=str(ROOT),
    )
    log: deque = deque(maxlen=400)

    def _reader():
        assert proc.stdout is not None
        for line in proc.stdout:
            log.append(line.rstrip())

    threading.Thread(target=_reader, daemon=True).start()

    deadline = time.time() + 15
    port = 0
    while time.time() < deadline:
        for line in list(log):
            m = re.search(r"listening on [^:]+:(\d+)", line)
            if m:
                port = int(m.group(1))
                break
        if port:
            break
        if proc.poll() is not None:
            raise RuntimeError("node je umro pri startu:\n" + "\n".join(log))
        time.sleep(0.02)
    if not port:
        proc.kill()
        raise RuntimeError("node nije podigao port u 15 s:\n" + "\n".join(log))
    return proc, port, log


@pytest.fixture()
def node(tmp_path):
    base = tmp_path / "gnp-base"
    base.mkdir()
    write_policy(base)
    proc, port, log = _start_node(base)
    yield Node(port, base)
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


@pytest.fixture()
def allowed_dir(tmp_path_factory):
    """Direktorij pod /tmp koji NIJE GNP base (dozvoljen za /fs write)."""
    return tmp_path_factory.mktemp("gnp-allowed")


# --------------------------------------------------------------------------
# In-process node with stubbed upstreams.
#
# The subprocess fixture above proves the gate.  These fixtures run the same
# Handler on an ephemeral port inside the test process so the six proxied
# endpoints (/screen /input /ui /mcp /acp /job) can be exercised *past* the
# gate: hc_call() and http_json() are replaced with fakes via monkeypatch, so
# no HC / harness / jobs service is needed.  The HTTP surface (status codes,
# audit, nonce, auth) is still the real one.
# --------------------------------------------------------------------------
PNG_BYTES = b"\x89PNG\r\n\x1a\n" + b"fake-png-payload"
JPG_BYTES = b"\xff\xd8\xff\xe0" + b"fake-jpeg-payload"


class HandlerStubs:
    """Fake HC (screen/UI/input) and fake harness/jobs HTTP upstream."""

    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.shot_path = tmp / "shot.png"
        self.shot_path.write_bytes(PNG_BYTES)
        self.shots_dir = tmp / "shots"
        self.shots_dir.mkdir(mode=0o700)

        self.hc_calls: list[str] = []
        self.hc_fail: set[str] = set()
        self.hc_handlers: dict = {}

        self.http_calls: list[dict] = []
        self.http_routes: dict = {}

    # -- fake HC (raw JSON line over TCP in production, a function here)
    def hc_call(self, cmd: str, timeout: float = 25.0) -> dict:
        self.hc_calls.append(cmd)
        name = str(cmd).split(" ", 1)[0]
        if name in self.hc_fail:
            return {"ok": False, "err": "fake hc failure"}
        fn = self.hc_handlers.get(name)
        if fn is not None:
            return fn(cmd)
        if name == "screenshot":
            return {"ok": True, "file": str(self.shot_path), "size": len(PNG_BYTES)}
        if name in ("shot_fast", "shot_region"):
            return {"ok": True, "w": 4, "h": 3,
                    "jpg_b64": base64.b64encode(JPG_BYTES).decode("ascii")}
        if name == "uiatree":
            return {"ok": True, "tree": [
                {"ref": "e1", "name": "OK", "role": "button"},
                {"ref": "e2", "name": "Cancel", "role": "button"},
            ]}
        if name == "windows":
            return {"ok": True, "windows": [{"id": 1, "title": "fake-window"}]}
        return {"ok": True, "out": "fake:" + str(cmd)}

    # -- fake harness (/mcp/tools, /mcp/call, /chat) and jobs (/jobs)
    def http_json(self, method: str, url: str, body=None, token: str = "",
                  timeout: float = 60.0):
        self.http_calls.append({"method": method, "url": url, "body": body,
                                "token": token, "timeout": timeout})
        path = urllib.parse.urlsplit(url).path
        override = self.http_routes.get((method, path))
        if override is not None:
            return override
        if (method, path) == ("GET", "/mcp/tools"):
            return 200, {"ok": True, "count": 1,
                         "tools": [{"name": "echo", "desc": "fake"}]}
        if (method, path) == ("POST", "/mcp/call"):
            name = (body or {}).get("name")
            return 200, {"ok": True, "name": name,
                         "result": {"echo": (body or {}).get("args")}}
        if (method, path) == ("POST", "/chat"):
            return 200, {"ok": True, "text": "acp-ok",
                         "sid": (body or {}).get("sid") or "sid-1"}
        if (method, path) == ("POST", "/jobs"):
            return 202, {"ok": True, "job_id": "job-1", "state": "queued"}
        return 404, {"ok": False, "err": "fake upstream: no route"}


def prepare_handler_node(monkeypatch, base: Path, tmp: Path):
    """Import gnp_node and point it at *base*, with stubbed upstreams.

    Returns (module, stubs).  The caller owns the server lifetime.
    """
    import gnp_node as gnp

    base.mkdir(parents=True, exist_ok=True)
    write_policy(base)
    stubs = HandlerStubs(tmp)

    monkeypatch.setattr(gnp, "BASE", str(base))
    monkeypatch.setattr(gnp, "DB_PATH", str(base / "node_leases.db"))
    monkeypatch.setattr(gnp, "AUDIT_PATH", str(base / "node_audit.jsonl"))
    monkeypatch.setattr(gnp, "AGENTS_PATH", str(base / "node_agents.json"))
    monkeypatch.setattr(gnp, "NODE", "test-node")
    monkeypatch.setattr(gnp, "TOKEN", TOKENS["legacy"])
    monkeypatch.setattr(gnp, "HARNESS_TOKEN", "tok-harness-outbound")
    monkeypatch.setattr(gnp, "TRUST_LOOPBACK", False)
    # Fresh per-test state (the module is imported once per pytest process).
    monkeypatch.setattr(gnp, "_db_ready", False)
    monkeypatch.setattr(gnp, "_agents_cache", {"mtime": 0.0, "data": None})
    monkeypatch.setattr(gnp, "_audit_state",
                        {"seq": 0, "last": "genesis", "loaded": False})
    monkeypatch.setattr(gnp, "_nonce_seen", {})
    # No probing of real local ports during /caps or node_name lookups.
    monkeypatch.setattr(gnp, "_port_open", lambda *a, **k: False)
    # Keep screenshot files inside tmp instead of the shared /tmp dir.
    monkeypatch.setattr(gnp, "_ensure_private_dir",
                        lambda _d: str(stubs.shots_dir))
    monkeypatch.setattr(gnp, "hc_call", stubs.hc_call)
    monkeypatch.setattr(gnp, "http_json", stubs.http_json)
    monkeypatch.setattr(gnp.Handler, "log_message", lambda *a, **k: None)
    # The per-request stdout mirror is written from a server thread and can
    # land after pytest's capture ends; the file audit is what the tests read.
    monkeypatch.setattr(gnp, "print", lambda *a, **k: None, raising=False)
    return gnp, stubs


def serve_in_process(gnp, ssl_context=None):
    """Start gnp.Handler on an ephemeral port in a daemon thread."""
    srv = gnp.Srv(("127.0.0.1", 0), gnp.Handler)
    if ssl_context is not None:
        srv.socket = ssl_context.wrap_socket(srv.socket, server_side=True)
    thread = threading.Thread(target=lambda: srv.serve_forever(poll_interval=0.05),
                              daemon=True)
    thread.start()
    return srv, thread, srv.server_address[1]


def stop_in_process(srv, thread) -> None:
    srv.shutdown()
    srv.server_close()
    thread.join(timeout=5)


@pytest.fixture()
def handler_node(tmp_path, monkeypatch):
    """Real HTTP node, stubbed HC/harness/jobs, fresh lease DB and audit."""
    base = tmp_path / "base"
    gnp, stubs = prepare_handler_node(monkeypatch, base, tmp_path)
    srv, thread, port = serve_in_process(gnp)
    node = Node(port, base)
    node.stubs = stubs
    node.gnp = gnp
    try:
        yield node
    finally:
        stop_in_process(srv, thread)
