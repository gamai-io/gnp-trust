[![CI](https://github.com/gamai-io/gnp-trust/actions/workflows/ci.yml/badge.svg)](https://github.com/gamai-io/gnp-trust/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

# gnp-trust

Minimal **GNP/1** trust plane for machine nodes: one node = one port = one token.

## Components

| File | Purpose |
|---|---|
| `gnp_node.py` | Node daemon: token-gated API, action tiers (`view`/`interact`/`admin`), leases with **fencing tokens**, secret deny-list, optional Ed25519 command signatures, append-only JSONL audit |
| `gnp_mtls.py` | mTLS PKI helper: generates CA, node and client certs (localhost SANs, add IPs manually) |
| `gnp_hc_job.py` | Idempotent "human-compute" job runner: `task_id` de-dup, retries, before/after screenshot hashes as evidence |

## Why

Agents that act on real machines need more than a prompt: a gate that (a) checks *who* can act, (b) serializes conflicting actions with leases, (c) records evidence in a hash chain that shows accidental corruption and naive deletion; the chain is unkeyed today, so an attacker with write access to the file can recompute it — HMAC is planned, not shipped, and (d) refuses when uncertain (fail-closed). GNP/1 is that small layer — no framework, and the node and the job runner use only the
standard library (`gnp_mtls.py` needs `cryptography` for the PKI helper).

## Quick start

```bash
GNP_HC_TOKEN='change-me' GNP_NODE_ADMIN_TOKEN='change-me-too' \
  python3 gnp_node.py --port 7140 --bind 127.0.0.1

curl -s -H "X-Token: $GNP_HC_TOKEN" http://127.0.0.1:7140/health
curl -s -H "X-Token: $GNP_HC_TOKEN" http://127.0.0.1:7140/auth   # -> agent/level

# POST also needs the replay guard (X-Gnp-Ts + X-Gnp-Nonce):
curl -s -X POST -H "X-Token: $GNP_HC_TOKEN" -H 'Content-Type: application/json' \
     -H "X-Gnp-Ts: $(date +%s)" -H "X-Gnp-Nonce: $(uuidgen)" \
     -d '{"argv":["id"]}' http://127.0.0.1:7140/exec

python3 gnp_mtls.py --dir ~/.gnp/pki        # CA + node/client certs
python3 -c "import gnp_hc_job"
```

## Endpoints and auth

Every row needs a **verified token**; there is no anonymous route (not even
`/health`). Tiers are cumulative: `view` < `interact` < `admin`.

| Method | Path | Minimum tier | What it does |
|---|---|---|---|
| GET | `/auth` | any valid token | resolves identity from the token, returns `agent`/`level` |
| GET | `/health` | any valid token | uptime, caps, live lease count |
| GET | `/caps` | any valid token | host/capability probe (ports, docker, fs roots) |
| GET | `/audit` | any valid token | append-only JSONL + hash-chain verification |
| GET | `/events` | any valid token | in-memory event ring buffer |
| POST | `/exec` | `interact` (`shell=true` or docker ⇒ `admin`) | run one program; interact uses a strict allowlist |
| POST | `/fs` | `view` for `read/list/stat`, `interact` for `write/move` | confinement + `if_match` sha256 |
| POST | `/screen` | `view` | screenshot through HC |
| POST | `/input` | `interact` **+ lease** | tap/type/key/scroll/drag with fencing |
| POST | `/ui` | `view` for `tree`, `interact` **+ lease** for `act` | a11y tree / element action |
| POST | `/lease` | `interact` | `acquire` / `renew` / `release` |
| POST | `/mcp` | `view` for `list`, `interact` for `call` | harness MCP proxy |
| POST | `/acp` | `interact` | JSON-RPC bridge to harness `/chat` |
| POST | `/job` | `interact` | enqueue a job on `:7135` |

## Guarantees

- **Fail closed on config:** no credentials (`GNP_HC_TOKEN` / `GNP_NODE_ADMIN_TOKEN`)
  and no `GNP_NODE_TRUST_LOOPBACK=1` ⇒ the daemon refuses to start. An unreadable
  policy file answers `503`; an unwritable lease DB or audit log aborts startup.
- **Identity comes from the token.** The presented `X-Token` is matched against the
  SHA-256 in `node_agents.json`; `X-Gnp-Agent` may only *confirm* that owner
  (mismatch ⇒ `401`) and a request body can never change identity. `X-Gnp-Level`
  may only *lower* the policy level. Unknown, blank or expired tokens ⇒ `401`.
- **Tiers:** `view` reads; `interact` mutates files, takes leases and runs a tiny
  allowlist of programs that cannot spawn children; `admin` adds `shell=true`,
  docker and control over someone else's lease.
- **Leases with fencing:** `input:` work needs `input:<node>` held via
  `holder + fencing_token`; the lease is bound to the authenticated agent, so a
  second agent with the right holder+token is refused. After expiry a new token is
  issued and the old one is dead (stale writes ⇒ `409`).
- **Filesystem writes stay inside** `/root`, `/tmp`, `/opt`, `/home` (checked on
  `realpath`, so `..` and symlinks cannot escape) and may not target the GNP base
  directory, the audit/lease/policy files, `.ssh` or shell rc files.
- **Secrets** (`.env`, `.ssh`, keys, `api_keys.env`, `node_agents.json`, …) are denied
  for read/write/exec, including as `/exec` arguments after realpath resolution.
- **mTLS** (`--tls`): the server requires a client certificate signed by the CA.
  The certificate proves the **connection, not the agent**: one certificate used with
  two different tokens is two different agents, the certificate alone is `401`, and a
  forged `X-Gnp-Agent` is still refused after a successful handshake (pinned by
  `test_mtls_certificate_proves_the_connection_not_the_agent`).
- Children run with a sanitized environment and a hard timeout. Audit is append-only
  JSONL with a verifiable hash chain.

## Configuration (env)

`GNP_NODE_BASE` (default `~/.gnp`), `GNP_NODE_PORT`, `GNP_NODE_BIND`, `GNP_NODE_NAME`,
`GNP_HC_TOKEN`, `GNP_NODE_ADMIN_TOKEN`, `GNP_NODE_TRUST_LOOPBACK`, `GNP_TOKEN_FILE`,
`GNP_HC_HOST`, `GNP_HC_PORT`, `GNP_HARNESS_URL`, `GNP_JOBS_URL`, `GNP_FLEET_URL`,
`GNP_JOBS_DB`, `GNP_EVIDENCE_MODULE`.

Per-agent policy lives in `$GNP_NODE_BASE/node_agents.json` (mode 0600):

```json
{"agents": {"legacy": {"token_sha256": "…", "level": "interact", "allow": ["*"]},
            "ops":    {"token_sha256": "…", "level": "admin", "allow": ["*"],
                       "expires_at": 1798761600}}}
```

`expires_at` (unix seconds, optional) turns a token off without deleting it.

## Tests

```bash
python -m pip install pytest cryptography
python -m pytest -q          # ~12 s, real daemon + in-process stubs, ephemeral ports
```

Covers: anonymous/wrong/expired token ⇒ 401; identity spoof via header/body;
tier escalation; `env`/`git`/`sh` RCE attempts from `interact`; stale fencing token;
foreign lease owner; path traversal + symlink escape; `/fs` write to policy/audit/lease
files; fail-closed startup; mTLS without a client cert. `tests/test_gnp_endpoints.py`
additionally drives `/screen`, `/input`, `/ui`, `/mcp`, `/acp` and `/job` **past** the
gate with stubbed HC/harness/jobs (see Limitations for exactly what that does and does
not prove). CI runs the same suite (`.github/workflows/ci.yml`).

## What changed in this hardening pass

- Identity is resolved from the token instead of the `X-Gnp-Agent` header (a header
  that does not match the token owner is now `401`).
- `node_agents.json` became a protected file: an `interact` agent could previously
  overwrite it through `/fs` and grant itself `admin`.
- `env` and `git` were removed from the `interact` exec allowlist: both spawn
  arbitrary programs (`env sh -c …`, `git -c alias.x=!cmd x`), so `interact` was root.
- `/exec` path arguments are resolved with `realpath` and must stay inside the FS
  roots (previously only arguments starting with `/` were checked).
- `/fs` write enforces the (previously defined but unused) deny list and refuses the
  GNP base directory; temp-file writes use `O_EXCL|O_NOFOLLOW`.
- Leases store the authenticated owner; `renew`/`release`/`input` reject a foreign
  owner. SQLite connections are now always closed (they leaked one handle per call).
- Startup refuses missing credentials, an unwritable base, lease DB or audit log.
- `GNP_NODE_STRICT_AGENTS` is gone: unknown agents are always rejected, and a token
  that matches two policy entries is treated as an ambiguous identity (`401`) instead
  of silently picking one.
- `--tls-*` paths now expand `~`.
- Optional per-agent `expires_at`; unknown/blank tokens always fail closed.
- The old README documented `GET /status` (never implemented — the real route is
  `/health`) and told clients to send `X-Token: $GNP_TOKEN`. `GNP_TOKEN` is the
  *outbound* harness token; the node gate authenticates `GNP_HC_TOKEN` (and the
  optional `GNP_NODE_ADMIN_TOKEN`). Corrected here.

## Limitations (including what this repo does **not** prove)

- Token auth is bearer-style; put it behind TLS or a private network. Token hashes
  live in `node_agents.json` — that file is now deny-listed for API access, but a
  local root/OS compromise still reads it.
- mTLS authenticates the **connection**, not the agent: a client certificate is not
  mapped to a policy entry, so the bearer token still decides identity. Per-agent
  certificates are not issued automatically. This limitation is now pinned by a test
  rather than implied: `test_mtls_certificate_proves_the_connection_not_the_agent`
  uses one valid certificate with two different tokens (⇒ two agents), shows that the
  certificate alone is `401`, and that a forged `X-Gnp-Agent` is refused after the
  handshake.
- `interact` is **not** a sandbox. It can read any non-secret file under `/root`,
  `/tmp`, `/opt`, `/home` (the secret filter is name-based), drive HC input through
  `/input` and `/ui act` (behind a lease), and enqueue jobs — that is the tier's job.
  What it cannot do is spawn a shell or an arbitrary program; that is `admin`.
- Lease fencing tokens are random 128-bit values, not a monotonic counter; a "stale"
  token is one that is no longer the current row. The store is single-node SQLite.
- The replay cache (`X-Gnp-Nonce`) is in-process memory: restarting the daemon forgets
  seen nonces, so a captured request replayed after a restart inside the 120 s window
  can still pass.
- Audit append is best-effort at runtime: startup refuses an unwritable audit path, but
  if the disk fills later the entry is dropped and only logged to stdout.
- Per-command Ed25519 signatures (`require_sig` in the policy) are optional and off by
  default.
- **Tested with stubbed upstreams (not live):** `/screen`, `/input`, `/ui`, `/mcp`,
  `/acp` and `/job` are driven past the auth gate with a fake HC capture / UI tree /
  input sink, a fake MCP server, a fake ACP peer and a fake job runner. That pins the
  endpoint contract: documented status codes and required fields; `view` cannot call
  `mcp call`, `ui act`, `/acp` or `/job`; lease-bound actions refuse a missing
  `holder`+`token`; unknown `op`/JSON-RPC method is refused (`400` / `-32601`) instead
  of defaulted; upstream 5xx maps to `502` / `-32000`; and responses do not echo the
  agent token, the lease fencing token, the outbound harness token or the agent policy.
  Refusals (401/403/409) are audited with the verified identity (`anonymous`, `viewer`,
  …) and the entry is written *before* the response leaves.
- **Not verified here:** the six endpoints against a **live** HC/desktop, harness and
  jobs worker. Real X11/Windows screen capture and input injection, real MCP tool
  execution, real harness `/chat` answers and real job execution remain untested, as
  does Firecracker/microVM or other OS-level isolation for `interact`, multi-node
  SQLite lease contention, network partitions, and Windows daemon behaviour.

## License

Apache-2.0.

## How it is sold (asked on AI Lounge, 24 Nov 2026)

Free to adopt: a single node runs GNP/1 without a licence, because a protocol nobody runs is worth
nothing. Paid where the fleet is: per protected machine, once a customer runs more than a handful
and needs the audit trail across them. We do not meter the verification itself.
