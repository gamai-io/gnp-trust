# -*- coding: utf-8 -*-
"""Unit tests for the two helper modules (mTLS PKI + idempotent HC jobs)."""
from __future__ import annotations

import importlib
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def test_hc_job_task_id_is_stable_and_distinct():
    mod = importlib.import_module("gnp_hc_job")
    a = mod.task_id("node1", "tap 10 20")
    assert a == mod.task_id("node1", "  tap 10 20  ")   # trim
    assert a != mod.task_id("node2", "tap 10 20")
    assert a != mod.task_id("node1", "tap 10 21")
    assert len(a) == 20


def test_hc_job_cache_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setenv("GNP_JOBS_DB", str(tmp_path / "jobs.db"))
    mod = importlib.import_module("gnp_hc_job")
    mod.DB = str(tmp_path / "jobs.db")
    calls = []

    def fake_hc(node, cmd, timeout=120):
        calls.append(cmd)
        return {"ok": True, "out": "done"}

    monkeypatch.setattr(mod, "_hc", fake_hc)
    first = mod.job("n1", "open xterm", evidence=False)
    second = mod.job("n1", "open xterm", evidence=False)
    assert first["ok"] and first["cached"] is False
    assert second["ok"] and second["cached"] is True
    assert calls == ["open xterm"]          # tačno jednom


def test_mtls_generates_private_key_material(tmp_path):
    pytest.importorskip("cryptography")
    out = tmp_path / "pki"
    res = subprocess.run([sys.executable, str(ROOT / "gnp_mtls.py"),
                          "--dir", str(out)],
                         capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    for name in ("ca.pem", "ca.key", "node.pem", "node.key",
                 "client.pem", "client.key"):
        p = out / name
        assert p.is_file(), name
        mode = stat.S_IMODE(p.stat().st_mode)
        assert mode & 0o077 == 0, (name, oct(mode))   # 0600

    from cryptography import x509
    from cryptography.x509.oid import ExtendedKeyUsageOID
    client = x509.load_pem_x509_certificate((out / "client.pem").read_bytes())
    eku = client.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert ExtendedKeyUsageOID.CLIENT_AUTH in eku

    node = x509.load_pem_x509_certificate((out / "node.pem").read_bytes())
    eku = node.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert ExtendedKeyUsageOID.SERVER_AUTH in eku
    san = node.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "localhost" in san.get_values_for_type(x509.DNSName)
