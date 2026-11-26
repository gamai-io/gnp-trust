# -*- coding: utf-8 -*-
"""Security regression tests for the GNP/1 node daemon.

Each test starts the real daemon on an ephemeral port (see conftest.py) and
talks HTTP to it. The suite pins the trust properties README claims:

  * every endpoint needs a verified token (no anonymous, no loopback default),
  * identity comes from the token, never from X-Gnp-Agent / body,
  * blank/unknown/expired credentials fail closed,
  * tiers hold: view < interact < admin, and "interact" cannot spawn a shell,
  * leases reject stale fencing tokens and foreign owners,
  * /fs writes stay inside the roots and cannot rewrite policy/audit/lease files.
"""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

from conftest import NODE_PY, ROOT, TOKENS, sha256, write_policy

GET_ROUTES = ["/auth", "/health", "/caps", "/audit", "/events"]
POST_ROUTES = ["/exec", "/fs", "/screen", "/input", "/ui", "/lease", "/mcp", "/acp", "/job"]


def post_body(path: str) -> dict:
    if path == "/exec":
        return {"argv": ["id"]}
    if path == "/fs":
        return {"op": "list", "path": "/tmp"}
    if path == "/input":
        return {"op": "tap", "x": 1, "y": 1, "holder": "x", "lease_token": "y"}
    if path == "/lease":
        return {"op": "acquire", "resource": "input:test", "holder": "x"}
    if path == "/ui":
        return {"op": "tree"}
    if path == "/mcp":
        return {"op": "list"}
    if path == "/acp":
        return {"id": 1, "params": {"text": "hi"}}
    if path == "/job":
        return {"goal": "hi"}
    return {"op": "shot"}


# ------------------------------------------------------------------ auth gates
def test_every_endpoint_rejects_anonymous(node):
    for route in GET_ROUTES:
        code, payload = node.get(route)
        assert code == 401, (route, code, payload)
        assert payload.get("ok") is False
    for route in POST_ROUTES:
        code, payload = node.post(route, post_body(route))
        assert code == 401, (route, code, payload)
        assert payload.get("ok") is False


def test_identity_header_alone_does_not_authenticate(node):
    code, _ = node.get("/auth", headers={"X-Gnp-Agent": "admin"})
    assert code == 401


def test_wrong_and_unknown_tokens_are_refused(node):
    for bad in ("", "nope", TOKENS["legacy"] + "x", " ", TOKENS["admin"].upper()):
        code, payload = node.get("/auth", token=bad)
        assert code == 401, (bad, code, payload)


def test_expired_token_is_refused(node):
    code, payload = node.get("/auth", token=TOKENS["expired"])
    assert code == 401
    assert "istekao" in payload.get("err", "")


def test_unreadable_policy_fails_closed(node):
    # validan token, ali policy fajl je pokvaren -> 503, ne "default allow"
    node.base.joinpath("node_agents.json").write_text("{not json", encoding="utf-8")
    os.utime(node.base / "node_agents.json", (time.time() + 5, time.time() + 5))
    code, payload = node.get("/auth", token=TOKENS["legacy"])
    assert code == 503, payload
    assert payload.get("ok") is False


def test_identity_is_taken_from_the_token(node):
    # legitiman legacy token: identitet je legacy bez obzira na header/tijelo
    code, payload = node.get("/auth", token=TOKENS["legacy"],
                             headers={"X-Gnp-Agent": "legacy"})
    assert (code, payload["agent"], payload["level"]) == (200, "legacy", "interact")

    code, payload = node.post("/auth", {"agent": "admin", "level": "admin"},
                              token=TOKENS["legacy"])
    assert (code, payload["agent"], payload["level"]) == (200, "legacy", "interact")

    # header ne može tvrditi tuđi identitet
    code, payload = node.get("/auth", token=TOKENS["legacy"],
                             headers={"X-Gnp-Agent": "admin"})
    assert code == 401, payload

    code, payload = node.get("/auth", token=TOKENS["legacy"],
                             headers={"X-Gnp-Agent": "ghost"})
    assert code == 401, payload


def test_two_agents_sharing_one_token_are_ambiguous_and_refused(node):
    """Ako jedan token hash odgovara dvama agentima, identitet je neodređen -> 401."""
    policy = {"agents": {
        "a": {"token_sha256": sha256(TOKENS["legacy"]), "level": "interact"},
        "b": {"token_sha256": sha256(TOKENS["legacy"]), "level": "admin"},
    }}
    path = node.base / "node_agents.json"
    path.write_text(json.dumps(policy), encoding="utf-8")
    os.utime(path, (time.time() + 5, time.time() + 5))
    code, payload = node.get("/auth", token=TOKENS["legacy"])
    assert code == 401, payload
    assert "više agenata" in payload.get("err", "")


def test_level_header_cannot_escalate(node):
    code, payload = node.get("/auth", token=TOKENS["legacy"],
                             headers={"X-Gnp-Level": "admin"})
    assert (code, payload["level"]) == (200, "interact")
    # a može sniziti
    code, payload = node.get("/auth", token=TOKENS["legacy"],
                             headers={"X-Gnp-Level": "view"})
    assert (code, payload["level"]) == (200, "view")


def test_post_requires_nonce(node):
    code, payload = node.post("/auth", {}, token=TOKENS["legacy"], nonce=False)
    assert code == 409, payload
    assert "replay" in payload.get("err", "")


# ------------------------------------------------------------------ tiers
def test_low_tier_cannot_call_high_tier_actions(node):
    for path, body in (("/exec", {"argv": ["id"]}),
                       ("/lease", {"op": "acquire", "resource": "r", "holder": "v"}),
                       ("/fs", {"op": "write", "path": "/tmp/nope", "content": "x"})):
        code, payload = node.post(path, body, token=TOKENS["viewer"])
        assert code == 403, (path, code, payload)


def test_interact_cannot_spawn_arbitrary_programs(node):
    # ovo su bili stvarni RCE-ovi: env sh -c ... i git -c alias.x=!cmd x
    for argv in (["bash", "-c", "id"], ["sh", "-c", "id"],
                 ["env", "sh", "-c", "id"], ["git", "-c", "alias.pwn=!id", "pwn"],
                 ["python3", "-c", "print(1)"]):
        code, payload = node.post("/exec", {"argv": argv}, token=TOKENS["legacy"])
        assert code == 403, (argv, code, payload)
        assert "allowlist" in payload.get("err", "")


def test_interact_cannot_use_shell(node):
    code, payload = node.post("/exec", {"command": "id", "shell": True},
                              token=TOKENS["legacy"])
    assert code == 403


def test_exec_path_arguments_stay_in_roots(node):
    # apsolutno van allowlist-e
    code, payload = node.post("/exec", {"argv": ["cat", "/etc/passwd"]},
                              token=TOKENS["legacy"])
    assert code == 403, payload
    # relativno sa "..": stara verzija je provjeravala samo a.startswith("/")
    code, payload = node.post("/exec", {"argv": ["cat", "../etc/hostname"],
                                        "cwd": "/tmp"}, token=TOKENS["legacy"])
    assert code == 403, payload
    # tajna putanja, i relativno
    code, payload = node.post("/exec", {"argv": ["cat", "../../root/.ssh/id_rsa"],
                                        "cwd": "/tmp"}, token=TOKENS["legacy"])
    assert code == 403, payload


def test_exec_path_argument_symlink_is_resolved(node, allowed_dir):
    """Obično ime koje je symlink na tajnu ne smije proći kao "nije putanja"."""
    link = allowed_dir / "innocent"
    os.symlink("/root/.ssh/id_rsa", link)
    code, payload = node.post("/exec", {"argv": ["cat", "innocent"],
                                        "cwd": str(allowed_dir)},
                              token=TOKENS["legacy"])
    assert code == 403, payload

    code, payload = node.post("/exec", {"argv": ["grep", "root", "innocent"],
                                        "cwd": str(allowed_dir)},
                              token=TOKENS["legacy"])
    assert code == 403, payload


def test_admin_can_use_shell(node):
    code, payload = node.post("/exec", {"command": "echo gnp-admin-ok", "shell": True},
                              token=TOKENS["admin"])
    assert code == 200, payload
    assert payload["stdout"].strip() == "gnp-admin-ok"


def test_interact_can_run_allowlisted_program(node):
    code, payload = node.post("/exec", {"argv": ["id"]}, token=TOKENS["legacy"])
    assert code == 200, payload
    assert payload["rc"] == 0


# ------------------------------------------------------------------ filesystem
def test_fs_write_cannot_rewrite_agents_policy(node):
    """Bivši priv-esc: interact je mogao prepisati node_agents.json i postati admin."""
    forged = {"agents": {"legacy": {"token_sha256": sha256(TOKENS["legacy"]),
                                    "level": "admin", "allow": ["*"]}}}
    code, payload = node.post("/fs", {"op": "write",
                                      "path": str(node.base / "node_agents.json"),
                                      "content": json.dumps(forged)},
                              token=TOKENS["legacy"])
    assert code == 403, payload
    # i dalje je interact, ne admin
    _, auth = node.get("/auth", token=TOKENS["legacy"])
    assert auth["level"] == "interact"


def test_fs_cannot_touch_audit_or_lease_store(node):
    for name in ("node_audit.jsonl", "node_leases.db"):
        code, payload = node.post("/fs", {"op": "write",
                                          "path": str(node.base / name),
                                          "content": "forged"},
                                  token=TOKENS["legacy"])
        assert code == 403, (name, code, payload)


def test_fs_read_of_policy_is_denied(node):
    code, payload = node.post("/fs", {"op": "read",
                                      "path": str(node.base / "node_agents.json")},
                              token=TOKENS["legacy"])
    assert code == 403, payload


def test_fs_write_stays_inside_roots(node, allowed_dir):
    # van allowlist-e
    code, payload = node.post("/fs", {"op": "write", "path": "/etc/gnp-test-file",
                                      "content": "x"}, token=TOKENS["legacy"])
    assert code == 403, payload
    # u GNP base (audit/lease/policy) ne smije
    code, payload = node.post("/fs", {"op": "write", "path": str(node.base / "notes.txt"),
                                      "content": "x"}, token=TOKENS["legacy"])
    assert code == 403, payload
    # dozvoljen direktorij pod /tmp radi
    target = allowed_dir / "ok.txt"
    code, payload = node.post("/fs", {"op": "write", "path": str(target),
                                      "content": "zdravo"},
                              token=TOKENS["legacy"])
    assert code == 200, payload
    assert target.read_text() == "zdravo"


def test_fs_traversal_and_symlink_escape_refused(node, allowed_dir):
    for p in ("/tmp/../etc/passwd", "/tmp/../etc/gnp-escaped"):
        code, payload = node.post("/fs", {"op": "read", "path": p}, token=TOKENS["legacy"])
        assert code == 403, (p, code, payload)

    link = allowed_dir / "escape"
    os.symlink("/etc/passwd", link)
    code, payload = node.post("/fs", {"op": "read", "path": str(link)},
                              token=TOKENS["legacy"])
    assert code == 403, payload

    code, payload = node.post("/fs", {"op": "write", "path": str(link),
                                      "content": "pwned"}, token=TOKENS["legacy"])
    assert code == 403, payload


# ------------------------------------------------------------------ leases
def _expire_lease(base: Path, resource: str) -> None:
    db = sqlite3.connect(str(base / "node_leases.db"), timeout=10)
    try:
        db.execute("UPDATE leases SET expires_at=0 WHERE resource=?", (resource,))
        db.commit()
    finally:
        db.close()


def test_input_requires_a_lease(node):
    code, payload = node.post("/input", {"op": "tap", "x": 1, "y": 1},
                              token=TOKENS["legacy"])
    assert code == 409
    assert "lease" in payload.get("err", "")


def test_live_lease_is_exclusive_and_does_not_leak_token(node):
    res = "input:%s" % node.node_name
    code, first = node.post("/lease", {"op": "acquire", "resource": res,
                                       "holder": "worker-a"}, token=TOKENS["worker"])
    assert code == 200, first
    token = first["fencing_token"]
    assert token

    code, second = node.post("/lease", {"op": "acquire", "resource": res,
                                        "holder": "legacy-b"}, token=TOKENS["legacy"])
    assert code == 409, second
    assert "fencing_token" not in second


def test_stale_fencing_token_is_refused(node):
    res = "input:%s" % node.node_name
    code, first = node.post("/lease", {"op": "acquire", "resource": res,
                                       "holder": "w", "ttl": 300},
                            token=TOKENS["worker"])
    assert code == 200, first
    stale = first["fencing_token"]

    _expire_lease(node.base, res)

    code, second = node.post("/lease", {"op": "acquire", "resource": res,
                                        "holder": "w", "ttl": 300},
                             token=TOKENS["admin"])
    assert code == 200, second
    fresh = second["fencing_token"]
    assert fresh != stale

    # stari (stale) token više ne prolazi
    code, payload = node.post("/lease", {"op": "renew", "resource": res,
                                         "holder": "w", "token": stale},
                              token=TOKENS["worker"])
    assert code == 409, payload

    # ni /input sa stale tokenom
    code, payload = node.post("/input", {"op": "tap", "x": 1, "y": 1,
                                         "holder": "w", "lease_token": stale},
                              token=TOKENS["worker"])
    assert code == 409, payload


def test_lease_owner_is_bound_to_the_verified_token(node):
    res = "input:%s" % node.node_name
    node.post("/lease", {"op": "acquire", "resource": res, "holder": "w", "ttl": 300},
              token=TOKENS["admin"])
    _, row = node.post("/lease", {"op": "renew", "resource": res, "holder": "w",
                                  "token": "nope"}, token=TOKENS["admin"])
    assert row["ok"] is False

    tok = sqlite3.connect(str(node.base / "node_leases.db")).execute(
        "SELECT token FROM leases WHERE resource=?", (res,)).fetchone()[0]

    # worker zna holder i fencing token, ali lease pripada adminu
    code, payload = node.post("/lease", {"op": "renew", "resource": res,
                                         "holder": "w", "token": tok},
                              token=TOKENS["worker"])
    assert code == 409, payload
    assert "drugom agentu" in payload.get("err", "")

    code, payload = node.post("/lease", {"op": "release", "resource": res,
                                         "holder": "w", "token": tok},
                              token=TOKENS["worker"])
    assert code == 409, payload

    # vlasnik može
    code, payload = node.post("/lease", {"op": "renew", "resource": res,
                                         "holder": "w", "token": tok},
                              token=TOKENS["admin"])
    assert code == 200, payload


# ------------------------------------------------------------------ audit
def test_audit_chain_is_valid_after_requests(node):
    node.post("/exec", {"argv": ["id"]}, token=TOKENS["legacy"])
    code, payload = node.get("/audit?limit=10", token=TOKENS["legacy"])
    assert code == 200
    assert payload["chain_valid"] is True
    assert payload["total"] >= 1


# ------------------------------------------------------------------ startup
def _run_node(tmp_path: Path, extra_env: dict) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items()
           if k not in ("GNP_HC_TOKEN", "GNP_TOKEN", "GNP_NODE_ADMIN_TOKEN",
                        "GNP_NODE_TRUST_LOOPBACK", "GNP_TOKEN_FILE")}
    env.update({"GNP_NODE_BASE": str(tmp_path / "base"),
                "GNP_TOKEN_FILE": str(tmp_path / "missing-token"),
                "PYTHONUNBUFFERED": "1"})
    env.update(extra_env)
    return subprocess.run([sys.executable, str(NODE_PY), "--port", "0",
                           "--bind", "127.0.0.1"],
                          capture_output=True, text=True, timeout=20, env=env,
                          cwd=str(ROOT))


def test_daemon_refuses_to_start_without_credentials(tmp_path):
    (tmp_path / "base").mkdir()
    res = _run_node(tmp_path, {"GNP_HC_TOKEN": "", "GNP_NODE_ADMIN_TOKEN": ""})
    assert res.returncode == 2, (res.returncode, res.stdout, res.stderr)
    assert "FAIL" in res.stdout


def test_daemon_refuses_to_start_with_unusable_state(tmp_path):
    res = _run_node(tmp_path, {"GNP_HC_TOKEN": "t", "GNP_NODE_BASE": "/proc/nope"})
    assert res.returncode == 3, (res.returncode, res.stdout, res.stderr)


def test_mtls_requires_a_client_certificate(tmp_path):
    """README tvrdi mTLS: provjeri da handshake bez klijentskog certa pada."""
    pytest.importorskip("cryptography")
    import ssl

    from conftest import Node, _start_node

    pki = tmp_path / "pki"
    subprocess.run([sys.executable, str(ROOT / "gnp_mtls.py"), "--dir", str(pki)],
                   check=True, capture_output=True, timeout=30)
    base = tmp_path / "base"
    base.mkdir()
    write_policy(base)
    proc, port, log = _start_node(base, None, args=(
        "--tls", "--tls-cert", str(pki / "node.pem"),
        "--tls-key", str(pki / "node.key"), "--tls-ca", str(pki / "ca.pem")))
    try:
        ctx = ssl.create_default_context(cafile=str(pki / "ca.pem"))
        ctx.load_cert_chain(str(pki / "client.pem"), str(pki / "client.key"))
        good = Node(port, base, scheme="https", ssl_context=ctx)
        code, payload = good.get("/auth", token=TOKENS["legacy"])
        assert (code, payload["agent"]) == (200, "legacy")

        # bez klijentskog certa TLS handshake mora pasti
        no_cert = ssl.create_default_context(cafile=str(pki / "ca.pem"))
        bad = Node(port, base, scheme="https", ssl_context=no_cert)
        with pytest.raises(Exception):
            bad.get("/health", token=TOKENS["legacy"])
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def test_loopback_trust_is_explicit_and_never_admin(tmp_path):
    """GNP_NODE_TRUST_LOOPBACK=1: lokalni proces bez tokena = 'loopback' interact."""
    base = tmp_path / "base"
    base.mkdir()
    from conftest import _start_node  # noqa: E402
    proc, port, _log = _start_node(
        base, {"GNP_HC_TOKEN": "", "GNP_NODE_ADMIN_TOKEN": "",
               "GNP_NODE_TRUST_LOOPBACK": "1"})
    try:
        from conftest import Node
        n = Node(port, base)
        code, payload = n.get("/auth")
        assert code == 200, payload
        assert payload["agent"] == "loopback"
        assert payload["level"] == "interact"

        # header ne može izmisliti admina
        code, _ = n.get("/auth", headers={"X-Gnp-Agent": "admin"})
        assert code == 401

        # i loopback ne dobija admin akcije
        code, _ = n.post("/exec", {"command": "id", "shell": True})
        assert code == 403
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
