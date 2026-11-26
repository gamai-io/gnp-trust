# -*- coding: utf-8 -*-
"""Pytest fixtures: pravi GNP node daemon na efemernom portu + HTTP klijent.

Svaki test dobija svjež BASE direktorij i svjež proces, pa nema dijeljenog
stanja (lease DB, audit, agents.json). Port je 0 -> OS dodijeli slobodan.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections import deque
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
NODE_PY = ROOT / "gnp_node.py"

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
