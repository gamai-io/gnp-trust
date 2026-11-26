# -*- coding: utf-8 -*-
"""Contract tests for the six proxied endpoints, past the auth/lease gate.

`tests/test_gnp_node.py` stops at the gate.  These tests run the real HTTP
handler in-process with `hc_call` / `http_json` replaced by fakes, so each
endpoint's own contract is exercised without a live HC, harness or jobs
service:

  /screen  fake screen capture        /mcp  fake MCP server
  /input   fake HC input              /acp  fake ACP peer (harness /chat)
  /ui      fake UI tree               /job  fake job runner

What is pinned: status codes, required fields, view-tier refusal, lease
requirement (holder + fencing token) on lease-bound actions, unknown actions
refused instead of defaulted, upstream error mapping, and that responses never
echo the agent token, the lease fencing token, the outbound harness token or
the agent policy.
"""
from __future__ import annotations

import base64
import json
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import (JPG_BYTES, PNG_BYTES, ROOT, TOKENS, Node,
                      prepare_handler_node, serve_in_process, stop_in_process)

NODE_RES = "input:test-node"          # do_input/do_ui use "input:<GNP_NODE_NAME>"


# ------------------------------------------------------------------ helpers
def _acquire(node, holder: str, token: str = TOKENS["worker"], ttl: float = 300.0) -> str:
    code, body = node.post("/lease", {"op": "acquire", "resource": NODE_RES,
                                      "holder": holder, "ttl": ttl}, token=token)
    assert code == 200, body
    assert body["fencing_token"]
    return body["fencing_token"]


def _assert_no_leak(payload, *secrets: str) -> None:
    blob = json.dumps(payload, default=str, ensure_ascii=False)
    for secret in secrets:
        assert secret not in blob, (secret, blob)
    # The policy file (hashes + levels for every agent) is never echoed.
    assert "token_sha256" not in blob, blob
    assert '"agents"' not in blob, blob


# ------------------------------------------------------------------ /screen
def test_screen_shot_serves_a_fake_capture_to_a_view_token(handler_node):
    node = handler_node
    code, body = node.post("/screen", {"op": "shot", "b64": True},
                           token=TOKENS["viewer"])
    assert code == 200, body
    assert body["ok"] is True and body["op"] == "shot"
    assert body["path"] == str(node.stubs.shot_path)
    assert body["bytes"] == len(PNG_BYTES)
    assert body["mime"] == "image/png"
    assert base64.b64decode(body["img_b64"]) == PNG_BYTES
    assert node.stubs.hc_calls == ["screenshot"]
    _assert_no_leak(body, TOKENS["viewer"])


def test_screen_shot_fast_writes_the_decoded_frame(handler_node):
    node = handler_node
    code, body = node.post("/screen", {"op": "shot_fast"}, token=TOKENS["viewer"])
    assert code == 200, body
    assert body["ok"] is True and body["op"] == "shot_fast"
    assert body["mime"] == "image/jpeg" and (body["w"], body["h"]) == (4, 3)
    assert Path(body["path"]).read_bytes() == JPG_BYTES
    assert body["bytes"] == len(JPG_BYTES)
    assert node.stubs.hc_calls == ["shot_fast"]
    assert Path(body["path"]).parent == node.stubs.shots_dir


def test_screen_unknown_op_is_refused_not_defaulted_to_shot(handler_node):
    code, body = handler_node.post("/screen", {"op": "bogus"},
                                   token=TOKENS["viewer"])
    assert code == 400, body
    assert "nepoznat screen op" in body["err"]
    assert handler_node.stubs.hc_calls == []


def test_screen_region_requires_geometry(handler_node):
    code, body = handler_node.post("/screen", {"op": "region", "x": 1, "y": 2},
                                   token=TOKENS["viewer"])
    assert code == 400, body
    assert handler_node.stubs.hc_calls == []


def test_screen_upstream_failure_is_reported_without_inventing_a_path(handler_node):
    node = handler_node
    node.stubs.hc_fail.add("screenshot")
    code, body = node.post("/screen", {"op": "shot"}, token=TOKENS["viewer"])
    assert code == 200, body
    assert body["ok"] is False and body["op"] == "shot"
    assert body["hc"]["err"] == "fake hc failure"
    assert "path" not in body


# ------------------------------------------------------------------ /input
def test_input_without_holder_and_token_is_refused_before_hc(handler_node):
    code, body = handler_node.post("/input", {"op": "tap", "x": 1, "y": 1},
                                   token=TOKENS["worker"])
    assert code == 409, body
    assert "lease" in body["err"]
    assert handler_node.stubs.hc_calls == []


def test_view_token_cannot_input_even_with_a_valid_lease(handler_node):
    node = handler_node
    token = _acquire(node, "admin-holder", token=TOKENS["admin"])
    code, body = node.post("/input", {"op": "tap", "x": 1, "y": 1,
                                      "holder": "admin-holder",
                                      "lease_token": token},
                           token=TOKENS["viewer"])
    assert code == 403, body
    assert "interact" in body["err"]
    assert node.stubs.hc_calls == []


def test_input_tap_with_own_lease_reaches_the_fake_hc(handler_node):
    node = handler_node
    token = _acquire(node, "w1")
    code, body = node.post("/input", {"op": "tap", "x": 5, "y": 6,
                                      "holder": "w1", "lease_token": token},
                           token=TOKENS["worker"])
    assert code == 200, body
    assert body["ok"] is True and body["op"] == "tap"
    assert body["lease"] == {"resource": NODE_RES, "holder": "w1"}
    assert node.stubs.hc_calls == ["tap 5 6"]
    # The fencing token stays with the lease owner; it is not echoed back.
    _assert_no_leak(body, token, TOKENS["worker"])


def test_input_unknown_op_is_refused_not_defaulted_to_tap(handler_node):
    node = handler_node
    token = _acquire(node, "w1")
    code, body = node.post("/input", {"op": "bogus", "holder": "w1",
                                      "lease_token": token},
                           token=TOKENS["worker"])
    assert code == 400, body
    assert "nepoznat input op" in body["err"]
    assert node.stubs.hc_calls == []


def test_input_tap_requires_coordinates(handler_node):
    node = handler_node
    token = _acquire(node, "w1")
    code, body = node.post("/input", {"op": "tap", "x": 1, "holder": "w1",
                                      "lease_token": token},
                           token=TOKENS["worker"])
    assert code == 400, body
    assert node.stubs.hc_calls == []


# ------------------------------------------------------------------ /ui
def test_ui_tree_is_available_to_a_view_token(handler_node):
    node = handler_node
    code, body = node.post("/ui", {"op": "tree"}, token=TOKENS["viewer"])
    assert code == 200, body
    assert body["ok"] is True and body["op"] == "tree"
    assert body["result"]["tree"][0]["ref"] == "e1"
    assert node.stubs.hc_calls == ["uiatree"]
    _assert_no_leak(body, TOKENS["viewer"])


def test_ui_act_requires_a_lease(handler_node):
    code, body = handler_node.post("/ui", {"op": "act", "name": "e1"},
                                   token=TOKENS["worker"])
    assert code == 409, body
    assert "lease" in body["err"]
    assert handler_node.stubs.hc_calls == []


def test_view_token_cannot_ui_act_even_with_a_valid_lease(handler_node):
    node = handler_node
    token = _acquire(node, "admin-holder", token=TOKENS["admin"])
    code, body = node.post("/ui", {"op": "act", "name": "e1",
                                   "holder": "admin-holder",
                                   "lease_token": token},
                           token=TOKENS["viewer"])
    assert code == 403, body
    assert "interact" in body["err"]
    assert node.stubs.hc_calls == []


def test_ui_act_requires_a_name(handler_node):
    node = handler_node
    token = _acquire(node, "w1")
    code, body = node.post("/ui", {"op": "act", "holder": "w1",
                                   "lease_token": token},
                           token=TOKENS["worker"])
    assert code == 400, body
    assert node.stubs.hc_calls == []


def test_ui_act_with_own_lease_reaches_the_fake_hc(handler_node):
    node = handler_node
    token = _acquire(node, "w1")
    code, body = node.post("/ui", {"op": "act", "name": "e1", "holder": "w1",
                                   "lease_token": token},
                           token=TOKENS["worker"])
    assert code == 200, body
    assert body["ok"] is True and body["name"] == "e1"
    assert node.stubs.hc_calls == ["uiact e1"]
    _assert_no_leak(body, token, TOKENS["worker"])


def test_ui_unknown_op_is_refused(handler_node):
    code, body = handler_node.post("/ui", {"op": "bogus"}, token=TOKENS["viewer"])
    assert code == 400, body
    assert "tree|act" in body["err"]
    assert handler_node.stubs.hc_calls == []


# ------------------------------------------------------------------ /mcp
def test_mcp_list_is_view_and_forwards_only_the_outbound_token(handler_node):
    node = handler_node
    code, body = node.post("/mcp", {"op": "list"}, token=TOKENS["viewer"])
    assert code == 200, body
    assert body["count"] == 1 and body["tools"]["tools"][0]["name"] == "echo"
    forwarded = [c for c in node.stubs.http_calls if c["method"] == "GET"]
    assert len(forwarded) == 1
    assert forwarded[0]["token"] == "tok-harness-outbound"   # GNP_TOKEN, not X-Token
    assert forwarded[0]["token"] != TOKENS["viewer"]
    _assert_no_leak(body, TOKENS["viewer"], "tok-harness-outbound")


def test_view_token_cannot_mcp_call(handler_node):
    code, body = handler_node.post("/mcp", {"op": "call", "name": "echo"},
                                   token=TOKENS["viewer"])
    assert code == 403, body
    assert handler_node.stubs.http_calls == []


def test_mcp_call_reaches_the_fake_server(handler_node):
    node = handler_node
    code, body = node.post("/mcp", {"op": "call", "name": "echo",
                                    "args": {"v": 1}}, token=TOKENS["worker"])
    assert code == 200, body
    assert body["name"] == "echo"
    assert body["result"]["result"]["echo"] == {"v": 1}
    call = [c for c in node.stubs.http_calls if c["method"] == "POST"][-1]
    assert call["body"] == {"name": "echo", "args": {"v": 1}}
    assert call["token"] == "tok-harness-outbound"
    _assert_no_leak(body, TOKENS["worker"], "tok-harness-outbound")


def test_mcp_call_requires_a_name(handler_node):
    code, body = handler_node.post("/mcp", {"op": "call"},
                                   token=TOKENS["worker"])
    assert code == 400, body
    assert handler_node.stubs.http_calls == []


def test_mcp_unknown_op_is_refused(handler_node):
    code, body = handler_node.post("/mcp", {"op": "bogus"}, token=TOKENS["viewer"])
    assert code == 400, body
    assert "list|call" in body["err"]
    assert handler_node.stubs.http_calls == []


def test_mcp_upstream_error_maps_to_502(handler_node):
    node = handler_node
    node.stubs.http_routes[("POST", "/mcp/call")] = (500, {"ok": False})
    code, body = node.post("/mcp", {"op": "call", "name": "echo"},
                           token=TOKENS["worker"])
    assert code == 502, body
    assert "500" in body["err"]


# ------------------------------------------------------------------ /acp
def test_view_token_cannot_use_acp(handler_node):
    code, body = handler_node.post("/acp", {"id": 1, "params": {"text": "hi"}},
                                   token=TOKENS["viewer"])
    assert code == 403, body
    assert handler_node.stubs.http_calls == []


def test_acp_prompt_reaches_the_fake_peer(handler_node):
    node = handler_node
    code, body = node.post("/acp", {"jsonrpc": "2.0", "id": 7,
                                    "method": "session/prompt",
                                    "params": {"text": "hi"}},
                           token=TOKENS["worker"])
    assert code == 200, body
    assert body["id"] == 7 and body["result"]["text"] == "acp-ok"
    call = [c for c in node.stubs.http_calls if c["method"] == "POST"][-1]
    assert call["body"] == {"text": "hi"}
    assert call["token"] == "tok-harness-outbound"
    _assert_no_leak(body, TOKENS["worker"], "tok-harness-outbound")


def test_acp_missing_text_is_a_jsonrpc_invalid_params_error(handler_node):
    code, body = handler_node.post("/acp", {"id": 3, "params": {}},
                                   token=TOKENS["worker"])
    assert code == 200, body
    assert body["error"]["code"] == -32602
    assert handler_node.stubs.http_calls == []


def test_acp_unknown_method_is_refused_not_treated_as_a_prompt(handler_node):
    code, body = handler_node.post("/acp", {"jsonrpc": "2.0", "id": 9,
                                            "method": "session/cancel",
                                            "params": {"text": "hi"}},
                                   token=TOKENS["worker"])
    assert code == 200, body
    assert body["error"]["code"] == -32601, body
    assert "supported" in body["error"]["data"]
    # An unknown method must not be silently forwarded as a chat prompt.
    assert handler_node.stubs.http_calls == []


def test_acp_upstream_failure_is_a_jsonrpc_error(handler_node):
    node = handler_node
    node.stubs.http_routes[("POST", "/chat")] = (500, {"ok": False})
    code, body = node.post("/acp", {"id": 4, "params": {"text": "hi"}},
                           token=TOKENS["worker"])
    assert code == 200, body
    assert body["error"]["code"] == -32000
    assert "500" in body["error"]["message"]


# ------------------------------------------------------------------ /job
def test_view_token_cannot_enqueue_a_job(handler_node):
    code, body = handler_node.post("/job", {"goal": "hi"}, token=TOKENS["viewer"])
    assert code == 403, body
    assert handler_node.stubs.http_calls == []


def test_job_goal_reaches_the_fake_runner(handler_node):
    node = handler_node
    code, body = node.post("/job", {"goal": "say hi", "type": "shell"},
                           token=TOKENS["worker"])
    assert code == 200, body
    assert body["ok"] is True
    assert body["job_id"] == "job-1" and body["state"] == "queued"
    call = [c for c in node.stubs.http_calls if c["method"] == "POST"][-1]
    assert call["body"] == {"text": "say hi", "type": "shell"}
    _assert_no_leak(body, TOKENS["worker"], "tok-harness-outbound")


def test_job_requires_a_goal(handler_node):
    code, body = handler_node.post("/job", {}, token=TOKENS["worker"])
    assert code == 400, body
    assert handler_node.stubs.http_calls == []


def test_job_upstream_error_maps_to_502(handler_node):
    node = handler_node
    node.stubs.http_routes[("POST", "/jobs")] = (500, {"ok": False})
    code, body = node.post("/job", {"goal": "hi"}, token=TOKENS["worker"])
    assert code == 502, body
    assert "500" in body["err"]


# ------------------------------------------------------------------ audit
def test_audit_records_refusals_with_the_verified_identity(handler_node):
    node = handler_node
    # gate refusal: no token
    code, _ = node.post("/exec", {"argv": ["id"]})
    assert code == 401
    # tier refusal: verified identity, insufficient level
    code, _ = node.post("/exec", {"command": "id", "shell": True},
                        token=TOKENS["viewer"])
    assert code == 403
    # lease refusal: verified identity, no lease
    code, _ = node.post("/input", {"op": "tap", "x": 1, "y": 1},
                        token=TOKENS["legacy"])
    assert code == 409

    code, audit = node.get("/audit?limit=50", token=TOKENS["legacy"])
    assert code == 200, audit
    assert audit["chain_valid"] is True
    assert audit["total"] >= 3
    entries = audit["entries"]

    def recorded(op, rc, agent):
        return any(e["op"] == op and e["rc"] == rc and e["agent"] == agent
                   for e in entries)

    assert recorded("POST /exec", 401, "anonymous"), entries
    assert recorded("POST /exec", 403, "viewer"), entries
    assert recorded("POST /input", 409, "legacy"), entries


# ------------------------------------------------------------------ mTLS
def test_mtls_certificate_proves_the_connection_not_the_agent(tmp_path, monkeypatch):
    """README limitation, pinned: a client cert is not an agent identity.

    One valid certificate, two different tokens => two different agents; the
    certificate alone authenticates nothing; a forged X-Gnp-Agent is refused
    even though the TLS handshake succeeded.
    """
    pytest.importorskip("cryptography")
    import ssl

    pki = tmp_path / "pki"
    subprocess.run([sys.executable, str(ROOT / "gnp_mtls.py"), "--dir", str(pki)],
                   check=True, capture_output=True, timeout=30)

    base = tmp_path / "base"
    gnp, _stubs = prepare_handler_node(monkeypatch, base, tmp_path)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(pki / "node.pem"), str(pki / "node.key"))
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(str(pki / "ca.pem"))
    srv, thread, port = serve_in_process(gnp, ctx)

    try:
        client_ctx = ssl.create_default_context(cafile=str(pki / "ca.pem"))
        client_ctx.load_cert_chain(str(pki / "client.pem"), str(pki / "client.key"))
        node = Node(port, base, scheme="https", ssl_context=client_ctx)

        # A valid certificate alone is not an identity.
        code, body = node.get("/auth")
        assert code == 401, body
        code, body = node.get("/auth", headers={"X-Gnp-Agent": "gnp-client"})
        assert code == 401, body

        # The same certificate, two tokens => two agents.
        code, worker = node.get("/auth", token=TOKENS["worker"])
        assert (code, worker["agent"], worker["level"]) == (200, "worker", "interact")
        code, legacy = node.get("/auth", token=TOKENS["legacy"])
        assert (code, legacy["agent"], legacy["level"]) == (200, "legacy", "interact")
        assert worker["agent"] != legacy["agent"]

        # mTLS does not make X-Gnp-Agent trustworthy.
        code, body = node.get("/auth", token=TOKENS["legacy"],
                              headers={"X-Gnp-Agent": "admin"})
        assert code == 401, body
        assert body.get("claimed") == "admin"

        # No client certificate => the handshake itself fails.
        no_cert = ssl.create_default_context(cafile=str(pki / "ca.pem"))
        bad = Node(port, base, scheme="https", ssl_context=no_cert)
        with pytest.raises(Exception):
            bad.get("/auth", token=TOKENS["legacy"])
    finally:
        stop_in_process(srv, thread)
