"""Tests for Alper Missing-Morphism Interpolator and both <95-line stdlib-only glue modules."""

from __future__ import annotations

import ast
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

import pytest

from rulegen.interpolator import (
    build_realistic_over_210k_payload,
    discover_glue_dir,
    run_alper_interpolation,
)

STDLIB_NAMES = set(sys.stdlib_module_names)


def _load_glue(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_both_glue_modules_under_95_lines_and_stdlib_only() -> None:
    glue_dir = discover_glue_dir()
    files = [
        glue_dir / "context_cliff_prefix_proxy.py",
        glue_dir / "zero_egress_cache_bridge.py",
    ]
    for path in files:
        assert path.is_file(), f"Missing glue module {path}"
        src = path.read_text(encoding="utf-8")
        lines = src.splitlines()
        assert len(lines) < 95, f"{path.name} has {len(lines)} lines (must be strictly < 95)"

        tree = ast.parse(src, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in STDLIB_NAMES, f"Non-stdlib import {top} in {path.name}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                assert top in STDLIB_NAMES, f"Non-stdlib import {top} in {path.name}"


def test_context_cliff_proxy_on_real_over_210k_payload() -> None:
    glue_dir = discover_glue_dir()
    proxy_path = glue_dir / "context_cliff_prefix_proxy.py"
    mod = _load_glue(proxy_path, "test_ctx_proxy")

    sys_prefix, doc_body, query = build_realistic_over_210k_payload()
    plan = mod.plan_cliff_safe_chunks(sys_prefix, doc_body, query, max_tokens=180_000)

    assert plan["original_tokens"] > 210_000
    assert plan["chunk_count"] >= 2
    assert all(c["total_tokens"] < 200_000 for c in plan["chunks"])
    assert all(c["total_tokens"] <= 180_000 for c in plan["chunks"])
    assert len({c["prefix_sha256"] for c in plan["chunks"]}) == 1
    assert len(plan["volatile_relocated"]) >= 2

    reconstructed = mod.reconstruct_body(plan["chunks"])
    assert reconstructed == doc_body

    merged = mod.map_reduce_merge([f"Summary chunk {c['index']}" for c in plan["chunks"]])
    assert merged["part_count"] == plan["chunk_count"]
    assert len(merged["sha256"]) == 64

    # Also verify runnable standalone CLI invocation
    cli_in = json.dumps({
        "system_prefix": sys_prefix,
        "document_body": doc_body[:20_000],
        "query": query,
        "max_tokens": 2_000,
    })
    proc = subprocess.run(
        [sys.executable, str(proxy_path)],
        input=cli_in,
        capture_output=True,
        text=True,
        check=True,
    )
    cli_out = json.loads(proc.stdout)
    assert cli_out["chunk_count"] >= 2
    assert all(t <= 2_000 for t in cli_out["chunk_tokens"])


def test_zero_egress_bridge_residency_and_sticky_ttl() -> None:
    glue_dir = discover_glue_dir()
    bridge_path = glue_dir / "zero_egress_cache_bridge.py"
    mod = _load_glue(bridge_path, "test_egress_bridge")

    rw = mod.rewrite_zero_egress_url(
        "https://acme-data.s3.us-east-1.amazonaws.com/rag/corpus.txt",
        target_residency="US",
        route_mode="r2_bandwidth_alliance",
    )
    assert rw["optimized_microusd_per_gb"] == 0
    assert rw["baseline_microusd_per_gb"] == 90_000
    assert rw["residency"] == "US"
    assert "/acme-data/rag/corpus.txt" in rw["rewritten_url"]

    # Residency violation MUST be rejected!
    with pytest.raises(ValueError, match="Residency violation"):
        mod.rewrite_zero_egress_url(
            "https://acme-data.s3.us-east-1.amazonaws.com/rag/corpus.txt",
            target_residency="EU",
        )

    router = mod.StickyCacheRouter(["https://pool-1.us", "https://pool-2.us"], ttl_seconds=300)
    r1 = router.route("abc123", residency="US", now=100.0)
    r2 = router.route("abc123", residency="US", now=220.0)
    r3 = router.route("abc123", residency="US", now=600.0)
    assert r1["endpoint"] == r2["endpoint"] == r3["endpoint"]
    assert r1["cache_hit"] is False
    assert r2["cache_hit"] is True
    assert r3["cache_hit"] is False  # expired beyond 300s TTL

    # Runnable standalone CLI check
    proc = subprocess.run(
        [sys.executable, str(bridge_path)],
        input=json.dumps({
            "url": "https://storage.googleapis.com/my-bucket/file.parquet",
            "residency": "EU",
        }),
        capture_output=True,
        text=True,
        check=True,
    )
    out = json.loads(proc.stdout)
    assert out["optimized_microusd_per_gb"] == 0
    assert out["bucket"] == "my-bucket"


def test_full_alper_interpolation_and_healed_lean_cert(tmp_path: Path) -> None:
    res = run_alper_interpolation("long_context_egress_deadlock", out_dir=tmp_path)

    assert "type mismatch" in res.failed_probe_error.lower()
    assert (tmp_path / "probe_deadlock.lean").is_file()
    assert (tmp_path / "certificate_interpolated.lean").is_file()
    assert res.healed_audit["passed"] is True
    assert res.healed_audit["forbidden_tokens_found"] == []
    assert res.healed_audit["disallowed_axioms"] == {}
    assert res.payload_verification["original_tokens"] > 210_000
    assert res.payload_verification["all_chunks_below_200k"] is True
    assert res.payload_verification["prefix_identical_across_chunks"] is True
    assert res.payload_verification["zero_bytes_dropped"] is True
    assert res.savings_pct >= 80.0
