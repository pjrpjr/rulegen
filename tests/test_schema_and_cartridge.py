"""Tests for strict .morph schema validation, SHA-256 snapshot pinning, and cartridge verification."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest
import yaml

from rulegen.cartridge import (
    CartridgeVerificationError,
    find_optimal_chains,
    load_cartridge,
    validate_cartridge,
)
from rulegen.schema import MorphRule, SchemaValidationError, WorkloadProfile


def _valid_rule_dict() -> dict:
    return {
        "id": "aws_nat_to_s3_gateway",
        "name": "AWS NAT -> S3 Gateway",
        "artery": "cloud_egress",
        "vendor": "AWS",
        "version": "1.0.0",
        "author_id": "rulegen-core",
        "domain_in": {
            "provider": "aws",
            "transport": "nat_gateway_public",
            "residency": "US",
            "cache_state": "na",
            "batch_mode": "na",
            "context_tier": "any",
        },
        "domain_out": {
            "provider": "aws",
            "transport": "s3_gateway_vpc_endpoint",
            "residency": "US",
            "cache_state": "na",
            "batch_mode": "na",
            "context_tier": "any",
        },
        "cost": {
            "unit": "per_gb",
            "baseline_microusd": 45_000,
            "optimized_microusd": 0,
            "multiplier_num": 0,
            "multiplier_den": 1,
            "formula_human": "$0.045/GB -> $0.00/GB",
        },
        "invariants": {
            "latency_delta_ms": -2,
            "max_added_latency_ms": 0,
            "residency_preserved": True,
            "semantic_class": "EXACT_BITWISE",
            "tos_compliant": True,
            "tos_justification": "Official AWS VPC Gateway Endpoint.",
        },
        "source": {
            "official_url": "https://aws.amazon.com/vpc/pricing/",
            "snapshot_file": "snapshots/test.txt",
            "snapshot_sha256": "a" * 64,
            "fetched_at": "2026-12-09",
            "excerpt": "$0.00/GB",
        },
    }


def test_schema_accepts_valid_morph() -> None:
    rule = MorphRule.from_dict(_valid_rule_dict())
    assert rule.id == "aws_nat_to_s3_gateway"
    assert rule.cost.savings_pct == 100.0
    assert rule.invariants.tos_compliant is True


def test_schema_rejects_tos_compliant_false() -> None:
    bad = copy.deepcopy(_valid_rule_dict())
    bad["invariants"]["tos_compliant"] = False
    with pytest.raises(SchemaValidationError, match="tos_compliant"):
        MorphRule.from_dict(bad)


def test_schema_rejects_bad_sha256() -> None:
    for bad_sha in ("abc123", "A" * 64, "g" * 64, ""):
        bad = copy.deepcopy(_valid_rule_dict())
        bad["source"]["snapshot_sha256"] = bad_sha
        with pytest.raises(SchemaValidationError, match="snapshot_sha256"):
            MorphRule.from_dict(bad)


def test_schema_rejects_cost_increase() -> None:
    bad = copy.deepcopy(_valid_rule_dict())
    bad["cost"]["baseline_microusd"] = 10_000
    bad["cost"]["optimized_microusd"] = 20_000
    with pytest.raises(SchemaValidationError, match="must be <="):
        MorphRule.from_dict(bad)


def test_schema_rejects_non_https_url_and_bad_enums() -> None:
    bad_url = copy.deepcopy(_valid_rule_dict())
    bad_url["source"]["official_url"] = "http://aws.amazon.com/vpc/pricing/"
    with pytest.raises(SchemaValidationError, match="https://"):
        MorphRule.from_dict(bad_url)

    bad_res = copy.deepcopy(_valid_rule_dict())
    bad_res["domain_out"]["residency"] = "EU"
    with pytest.raises(SchemaValidationError, match="residency mismatch"):
        MorphRule.from_dict(bad_res)

    bad_sem = copy.deepcopy(_valid_rule_dict())
    bad_sem["invariants"]["semantic_class"] = "APPROXIMATE_DEGRADED"
    with pytest.raises(SchemaValidationError, match="semantic_class"):
        MorphRule.from_dict(bad_sem)


def test_load_cartridge_and_tamper_detection(tmp_cartridge: Path) -> None:
    loaded = load_cartridge(tmp_cartridge)
    assert loaded.manifest.id == "test-ai-cloud-arteries"
    assert len(loaded.rules) == 6
    assert len(loaded.snapshot_hashes) == 6

    # Tamper 1 byte in a snapshot file -> MUST fail SHA-256 verification!
    snap = tmp_cartridge / "snapshots" / "aws_nat_to_s3_gateway_endpoint.txt"
    snap.write_text(snap.read_text(encoding="utf-8") + " ", encoding="utf-8")
    with pytest.raises(CartridgeVerificationError, match="SHA-256 mismatch"):
        load_cartridge(tmp_cartridge)


def test_find_optimal_chains_cross_artery(tmp_cartridge: Path) -> None:
    loaded = load_cartridge(tmp_cartridge)
    wl = WorkloadProfile.from_preset("growth")
    chains = find_optimal_chains(loaded, wl, max_hops=5, top_k=5)
    assert len(chains) >= 1
    top = chains[0]
    assert 3 <= len(top.morph_ids) <= 5
    assert top.artery_a_morph_ids and top.artery_b_morph_ids
    assert top.optimized_monthly_microusd < top.baseline_monthly_microusd
    assert top.savings_pct >= 65.0
    assert top.tos_compliant is True


def test_validate_cartridge_with_real_lean(tmp_cartridge: Path) -> None:
    res = validate_cartridge(tmp_cartridge, run_lean=True)
    assert res["valid"] is True, res["errors"]
    assert res["morph_count"] == 6
    assert res["sha256_verified_count"] == 6
    assert res["tos_verified_count"] == 6
    assert res["lean_audit"] is not None
    assert res["lean_audit"]["passed"] is True
    assert res["lean_audit"]["forbidden_tokens_found"] == []
    assert res["lean_audit"]["disallowed_axioms"] == {}
    assert len(res["lean_audit"]["declarations"]) >= 15

    # Reject a cartridge containing tos_compliant: false
    morph_file = tmp_cartridge / "morphs" / "aws_nat_to_s3_gateway_endpoint.morph.yaml"
    data = yaml.safe_load(morph_file.read_text(encoding="utf-8"))
    data["invariants"]["tos_compliant"] = False
    morph_file.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    bad_res = validate_cartridge(tmp_cartridge, run_lean=False)
    assert bad_res["valid"] is False
    assert any("tos_compliant" in e for e in bad_res["errors"])
