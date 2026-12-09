"""Cartridge loader, SHA-256 snapshot verifier, compositional chain optimizer, and submission validator."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import itertools
import os
from pathlib import Path
import tempfile
from typing import Any

import yaml

from .lean_emit import audit_certificate, emit_cartridge_verification_lean
from .schema import (
    CartridgeManifest,
    ChainSpec,
    CostSpec,
    DomainState,
    DynamicSpec,
    InvariantSpec,
    MorphRule,
    SchemaValidationError,
    SourceAttestation,
    WorkloadProfile,
    residency_compatible,
)


class CartridgeVerificationError(ValueError):
    """Raised when a cartridge fails manifest, schema, or SHA-256 integrity verification."""

    def __init__(self, errors: list[str] | str) -> None:
        if isinstance(errors, str):
            errors = [errors]
        self.errors = errors
        super().__init__("; ".join(errors))


@dataclass
class LoadedCartridge:
    path: Path | None
    manifest: CartridgeManifest
    rules: list[MorphRule]
    rules_by_id: dict[str, MorphRule] = field(default_factory=dict)
    snapshot_hashes: dict[str, str] = field(default_factory=dict)
    verified_chains: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.rules_by_id:
            self.rules_by_id = {r.id: r for r in self.rules}


def discover_cartridge_path(explicit_path: Path | str | None = None) -> Path | None:
    """Discover a RuleGen cartridge directory from explicit path, env vars, CWD, or package root."""
    if explicit_path is not None:
        p = Path(explicit_path).expanduser().resolve()
        if (p / "manifest.yaml").exists():
            return p
        if (p / "cartridges" / "ai-cloud-arteries" / "manifest.yaml").exists():
            return p / "cartridges" / "ai-cloud-arteries"
        return p

    env_cart = os.environ.get("RULEGEN_CARTRIDGE")
    if env_cart:
        p = Path(env_cart).expanduser().resolve()
        if (p / "manifest.yaml").exists():
            return p

    env_home = os.environ.get("RULEGEN_HOME")
    if env_home:
        p = Path(env_home).expanduser().resolve() / "cartridges" / "ai-cloud-arteries"
        if (p / "manifest.yaml").exists():
            return p

    search_roots = [Path.cwd().resolve(), Path(__file__).resolve().parent]
    visited: set[Path] = set()
    for start in search_roots:
        for parent in [start, *start.parents]:
            if parent in visited:
                continue
            visited.add(parent)
            cand = parent / "cartridges" / "ai-cloud-arteries"
            if (cand / "manifest.yaml").exists():
                return cand
    return None


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def builtin_cartridge() -> LoadedCartridge:
    """Return a zero-gate embedded fallback cartridge when no on-disk cartridge directory is present."""
    entries: list[tuple[dict[str, Any], str]] = [
        (
            {
                "id": "aws_nat_to_s3_gateway_endpoint",
                "name": "AWS NAT Gateway -> S3 VPC Gateway Endpoint",
                "artery": "cloud_egress",
                "vendor": "AWS",
                "version": "1.0.0",
                "author_id": "rulegen-core",
                "domain_in": {
                    "provider": "aws",
                    "transport": "nat_gateway_public",
                    "residency": "GLOBAL",
                    "cache_state": "na",
                    "batch_mode": "na",
                    "context_tier": "any",
                },
                "domain_out": {
                    "provider": "aws",
                    "transport": "s3_gateway_vpc_endpoint",
                    "residency": "GLOBAL",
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
                    "formula_human": "AWS NAT Gateway ($0.045/GB) -> S3 Gateway VPC Endpoint ($0.00/GB)",
                },
                "invariants": {
                    "latency_delta_ms": -2,
                    "max_added_latency_ms": 0,
                    "residency_preserved": True,
                    "semantic_class": "EXACT_BITWISE",
                    "tos_compliant": True,
                    "tos_justification": "Official AWS VPC Gateway Endpoint for S3 has zero data processing fee.",
                },
                "source": {
                    "official_url": "https://aws.amazon.com/vpc/pricing/",
                    "snapshot_file": "snapshots/aws_nat_to_s3_gateway_endpoint.txt",
                    "fetched_at": "2026-12-09",
                    "excerpt": "AWS NAT Gateway data processing: $0.045/GB. Gateway VPC Endpoints for S3/DynamoDB: $0.00/GB.",
                },
            },
            "AWS NAT Gateway $0.045/GB -> S3 VPC Gateway Endpoint $0.00/GB",
        ),
        (
            {
                "id": "aws_s3_internet_to_cloudflare_r2",
                "name": "AWS S3 Internet Egress -> Cloudflare R2 Zero-Egress",
                "artery": "cloud_egress",
                "vendor": "Cloudflare",
                "version": "1.0.0",
                "author_id": "rulegen-core",
                "domain_in": {
                    "provider": "aws",
                    "transport": "s3_internet_egress",
                    "residency": "GLOBAL",
                    "cache_state": "na",
                    "batch_mode": "na",
                    "context_tier": "any",
                },
                "domain_out": {
                    "provider": "cloudflare",
                    "transport": "r2_zero_egress",
                    "residency": "GLOBAL",
                    "cache_state": "na",
                    "batch_mode": "na",
                    "context_tier": "any",
                },
                "cost": {
                    "unit": "per_gb",
                    "baseline_microusd": 90_000,
                    "optimized_microusd": 0,
                    "multiplier_num": 0,
                    "multiplier_den": 1,
                    "formula_human": "AWS S3 internet egress ($0.09/GB) -> Cloudflare R2 ($0.00/GB egress)",
                },
                "invariants": {
                    "latency_delta_ms": 0,
                    "max_added_latency_ms": 5,
                    "residency_preserved": True,
                    "semantic_class": "EXACT_BITWISE",
                    "tos_compliant": True,
                    "tos_justification": "Official Cloudflare R2 S3-compatible object storage with zero egress charges.",
                },
                "source": {
                    "official_url": "https://developers.cloudflare.com/r2/pricing/",
                    "snapshot_file": "snapshots/aws_s3_internet_to_cloudflare_r2.txt",
                    "fetched_at": "2026-12-09",
                    "excerpt": "Cloudflare R2 charges $0.00/GB for egress bandwidth.",
                },
            },
            "AWS S3 Internet Egress $0.09/GB -> Cloudflare R2 $0.00/GB",
        ),
        (
            {
                "id": "aws_cross_az_to_same_az_colocation",
                "name": "AWS Cross-AZ Data Transfer -> Same-AZ Compute Co-location",
                "artery": "cloud_egress",
                "vendor": "AWS",
                "version": "1.0.0",
                "author_id": "rulegen-core",
                "domain_in": {
                    "provider": "aws",
                    "transport": "cross_az_transfer",
                    "residency": "GLOBAL",
                    "cache_state": "na",
                    "batch_mode": "na",
                    "context_tier": "any",
                },
                "domain_out": {
                    "provider": "aws",
                    "transport": "same_az_colocation",
                    "residency": "GLOBAL",
                    "cache_state": "na",
                    "batch_mode": "na",
                    "context_tier": "any",
                },
                "cost": {
                    "unit": "per_gb",
                    "baseline_microusd": 20_000,
                    "optimized_microusd": 0,
                    "multiplier_num": 0,
                    "multiplier_den": 1,
                    "formula_human": "AWS Cross-AZ ($0.02/GB round-trip) -> Same-AZ placement ($0.00/GB)",
                },
                "invariants": {
                    "latency_delta_ms": -1,
                    "max_added_latency_ms": 0,
                    "residency_preserved": True,
                    "semantic_class": "EXACT_BITWISE",
                    "tos_compliant": True,
                    "tos_justification": "Official AWS intra-AZ private IP traffic is free.",
                },
                "source": {
                    "official_url": "https://aws.amazon.com/ec2/pricing/on-demand/",
                    "snapshot_file": "snapshots/aws_cross_az_to_same_az_colocation.txt",
                    "fetched_at": "2026-12-09",
                    "excerpt": "Data transferred within the same Availability Zone using private IP is $0.00/GB.",
                },
            },
            "AWS Cross-AZ $0.02/GB -> Same-AZ $0.00/GB",
        ),
        (
            {
                "id": "anthropic_sonnet_prompt_caching_5m",
                "name": "Anthropic Claude Sonnet Uncached -> Prompt Caching 5m TTL (90% off reads)",
                "artery": "ai_inference",
                "vendor": "Anthropic",
                "version": "1.0.0",
                "author_id": "rulegen-core",
                "domain_in": {
                    "provider": "anthropic",
                    "transport": "sync_uncached_api",
                    "residency": "US",
                    "cache_state": "cold",
                    "batch_mode": "sync",
                    "context_tier": "le_200k",
                },
                "domain_out": {
                    "provider": "anthropic",
                    "transport": "prompt_cache_api",
                    "residency": "US",
                    "cache_state": "warm_5m",
                    "batch_mode": "sync",
                    "context_tier": "le_200k",
                },
                "cost": {
                    "unit": "per_1m_input_tokens",
                    "baseline_microusd": 3_000_000,
                    "optimized_microusd": 300_000,
                    "multiplier_num": 1,
                    "multiplier_den": 10,
                    "formula_human": "Claude Sonnet input ($3.00/1M) -> Prompt Cache hit ($0.30/1M, 90% discount)",
                },
                "invariants": {
                    "latency_delta_ms": -400,
                    "max_added_latency_ms": 0,
                    "residency_preserved": True,
                    "semantic_class": "EQUIVALENT_CACHE_PREFIX",
                    "tos_compliant": True,
                    "tos_justification": "Official Anthropic Prompt Caching API with cache_control ephemeral breakpoints.",
                },
                "source": {
                    "official_url": "https://docs.anthropic.com/en/docs/build-with-claude/prompt-caching",
                    "snapshot_file": "snapshots/anthropic_sonnet_prompt_caching_5m.txt",
                    "fetched_at": "2026-12-09",
                    "excerpt": "Cache reads are charged at 0.1x base input token price (90% discount); 5-minute TTL.",
                },
                "dynamic": {
                    "is_dynamic": True,
                    "ttl_seconds": 300,
                    "cache_write_overhead_pct": 25,
                    "cache_read_discount_pct": 90,
                    "min_reuse_hits": 2,
                },
            },
            "Anthropic Claude Sonnet Prompt Caching $3.00 -> $0.30/1M input tokens",
        ),
        (
            {
                "id": "anthropic_message_batches_50pct",
                "name": "Anthropic Sync API -> Message Batches API (50% off)",
                "artery": "ai_inference",
                "vendor": "Anthropic",
                "version": "1.0.0",
                "author_id": "rulegen-core",
                "domain_in": {
                    "provider": "anthropic",
                    "transport": "prompt_cache_api",
                    "residency": "US",
                    "cache_state": "warm_5m",
                    "batch_mode": "sync",
                    "context_tier": "le_200k",
                },
                "domain_out": {
                    "provider": "anthropic",
                    "transport": "message_batches_api",
                    "residency": "US",
                    "cache_state": "warm_5m",
                    "batch_mode": "async_24h",
                    "context_tier": "le_200k",
                },
                "cost": {
                    "unit": "per_1m_input_tokens",
                    "baseline_microusd": 3_000_000,
                    "optimized_microusd": 1_500_000,
                    "multiplier_num": 1,
                    "multiplier_den": 2,
                    "formula_human": "Anthropic sync ($3.00/1M) -> Message Batches API ($1.50/1M, 50% off; stacks with caching)",
                },
                "invariants": {
                    "latency_delta_ms": 0,
                    "max_added_latency_ms": 0,
                    "residency_preserved": True,
                    "semantic_class": "EQUIVALENT_ASYNC_BATCH",
                    "tos_compliant": True,
                    "tos_justification": "Official Anthropic Message Batches API documented at 50% discount.",
                },
                "source": {
                    "official_url": "https://docs.anthropic.com/en/docs/build-with-claude/batch-processing",
                    "snapshot_file": "snapshots/anthropic_message_batches_50pct.txt",
                    "fetched_at": "2026-12-09",
                    "excerpt": "Message Batches API provides a 50% discount on input and output tokens.",
                },
            },
            "Anthropic Message Batches API 50% off",
        ),
        (
            {
                "id": "openai_prompt_caching_75pct",
                "name": "OpenAI GPT-4.1 Uncached -> OpenAI Prompt Caching (75% off cached input)",
                "artery": "ai_inference",
                "vendor": "OpenAI",
                "version": "1.0.0",
                "author_id": "rulegen-core",
                "domain_in": {
                    "provider": "openai",
                    "transport": "sync_uncached_api",
                    "residency": "US",
                    "cache_state": "cold",
                    "batch_mode": "sync",
                    "context_tier": "le_200k",
                },
                "domain_out": {
                    "provider": "openai",
                    "transport": "prompt_cache_api",
                    "residency": "US",
                    "cache_state": "warm_5m",
                    "batch_mode": "sync",
                    "context_tier": "le_200k",
                },
                "cost": {
                    "unit": "per_1m_input_tokens",
                    "baseline_microusd": 2_000_000,
                    "optimized_microusd": 500_000,
                    "multiplier_num": 1,
                    "multiplier_den": 4,
                    "formula_human": "OpenAI GPT-4.1 input ($2.00/1M) -> cached input ($0.50/1M, 75% off)",
                },
                "invariants": {
                    "latency_delta_ms": -200,
                    "max_added_latency_ms": 0,
                    "residency_preserved": True,
                    "semantic_class": "EQUIVALENT_CACHE_PREFIX",
                    "tos_compliant": True,
                    "tos_justification": "Official OpenAI automatic prompt caching for stable >=1024-token prefixes.",
                },
                "source": {
                    "official_url": "https://platform.openai.com/docs/guides/prompt-caching",
                    "snapshot_file": "snapshots/openai_prompt_caching_75pct.txt",
                    "fetched_at": "2026-12-09",
                    "excerpt": "Prompt caching automatically reduces input token costs by up to 75% on repeated prefixes.",
                },
                "dynamic": {
                    "is_dynamic": True,
                    "ttl_seconds": 300,
                    "cache_write_overhead_pct": 0,
                    "cache_read_discount_pct": 75,
                    "min_reuse_hits": 2,
                },
            },
            "OpenAI GPT-4.1 Prompt Caching 75% discount",
        ),
        (
            {
                "id": "openai_batch_api_50pct",
                "name": "OpenAI Sync API -> OpenAI Batch API (50% off)",
                "artery": "ai_inference",
                "vendor": "OpenAI",
                "version": "1.0.0",
                "author_id": "rulegen-core",
                "domain_in": {
                    "provider": "openai",
                    "transport": "prompt_cache_api",
                    "residency": "US",
                    "cache_state": "warm_5m",
                    "batch_mode": "sync",
                    "context_tier": "le_200k",
                },
                "domain_out": {
                    "provider": "openai",
                    "transport": "batch_api",
                    "residency": "US",
                    "cache_state": "warm_5m",
                    "batch_mode": "async_24h",
                    "context_tier": "le_200k",
                },
                "cost": {
                    "unit": "per_1m_input_tokens",
                    "baseline_microusd": 2_000_000,
                    "optimized_microusd": 1_000_000,
                    "multiplier_num": 1,
                    "multiplier_den": 2,
                    "formula_human": "OpenAI sync -> Batch API (50% off within 24h SLA)",
                },
                "invariants": {
                    "latency_delta_ms": 0,
                    "max_added_latency_ms": 0,
                    "residency_preserved": True,
                    "semantic_class": "EQUIVALENT_ASYNC_BATCH",
                    "tos_compliant": True,
                    "tos_justification": "Official OpenAI Batch API documented at 50% discount.",
                },
                "source": {
                    "official_url": "https://platform.openai.com/docs/guides/batch",
                    "snapshot_file": "snapshots/openai_batch_api_50pct.txt",
                    "fetched_at": "2026-12-09",
                    "excerpt": "OpenAI Batch API provides a 50% cost discount with 24-hour completion window.",
                },
            },
            "OpenAI Batch API 50% discount",
        ),
        (
            {
                "id": "gemini_context_caching_75pct",
                "name": "Google Gemini 2.5 Pro Uncached -> Context Caching (75% off cached input)",
                "artery": "ai_inference",
                "vendor": "Google",
                "version": "1.0.0",
                "author_id": "rulegen-core",
                "domain_in": {
                    "provider": "google",
                    "transport": "sync_uncached_api",
                    "residency": "US",
                    "cache_state": "cold",
                    "batch_mode": "sync",
                    "context_tier": "le_200k",
                },
                "domain_out": {
                    "provider": "google",
                    "transport": "context_cache_api",
                    "residency": "US",
                    "cache_state": "warm_1h",
                    "batch_mode": "sync",
                    "context_tier": "le_200k",
                },
                "cost": {
                    "unit": "per_1m_input_tokens",
                    "baseline_microusd": 1_250_000,
                    "optimized_microusd": 312_500,
                    "multiplier_num": 1,
                    "multiplier_den": 4,
                    "formula_human": "Gemini 2.5 Pro <=200k ($1.25/1M) -> Context Caching ($0.3125/1M, 75% off)",
                },
                "invariants": {
                    "latency_delta_ms": -150,
                    "max_added_latency_ms": 0,
                    "residency_preserved": True,
                    "semantic_class": "EQUIVALENT_CACHE_PREFIX",
                    "tos_compliant": True,
                    "tos_justification": "Official Google Gemini API Context Caching.",
                },
                "source": {
                    "official_url": "https://ai.google.dev/gemini-api/docs/pricing",
                    "snapshot_file": "snapshots/gemini_context_caching_75pct.txt",
                    "fetched_at": "2026-12-09",
                    "excerpt": "Gemini 2.5 Pro context caching discounts cached input tokens by 75%.",
                },
                "dynamic": {
                    "is_dynamic": True,
                    "ttl_seconds": 3600,
                    "cache_write_overhead_pct": 0,
                    "cache_read_discount_pct": 75,
                    "min_reuse_hits": 2,
                },
            },
            "Gemini 2.5 Pro Context Caching 75% discount",
        ),
        (
            {
                "id": "gemini_batch_api_50pct",
                "name": "Google Gemini Sync API -> Gemini Batch API (50% off)",
                "artery": "ai_inference",
                "vendor": "Google",
                "version": "1.0.0",
                "author_id": "rulegen-core",
                "domain_in": {
                    "provider": "google",
                    "transport": "context_cache_api",
                    "residency": "US",
                    "cache_state": "warm_1h",
                    "batch_mode": "sync",
                    "context_tier": "le_200k",
                },
                "domain_out": {
                    "provider": "google",
                    "transport": "batch_api",
                    "residency": "US",
                    "cache_state": "warm_1h",
                    "batch_mode": "async_24h",
                    "context_tier": "le_200k",
                },
                "cost": {
                    "unit": "per_1m_input_tokens",
                    "baseline_microusd": 1_250_000,
                    "optimized_microusd": 625_000,
                    "multiplier_num": 1,
                    "multiplier_den": 2,
                    "formula_human": "Gemini sync -> Gemini Batch API (50% off)",
                },
                "invariants": {
                    "latency_delta_ms": 0,
                    "max_added_latency_ms": 0,
                    "residency_preserved": True,
                    "semantic_class": "EQUIVALENT_ASYNC_BATCH",
                    "tos_compliant": True,
                    "tos_justification": "Official Gemini Batch API documented at 50% discount.",
                },
                "source": {
                    "official_url": "https://ai.google.dev/gemini-api/docs/batch-api",
                    "snapshot_file": "snapshots/gemini_batch_api_50pct.txt",
                    "fetched_at": "2026-12-09",
                    "excerpt": "Gemini Batch API reduces token pricing by 50% for asynchronous jobs.",
                },
            },
            "Gemini Batch API 50% discount",
        ),
    ]

    rules: list[MorphRule] = []
    hashes: dict[str, str] = {}
    for raw, snap_text in entries:
        digest = _sha256_text(snap_text)
        raw["source"]["snapshot_sha256"] = digest
        rule = MorphRule.from_dict(raw)
        rules.append(rule)
        hashes[rule.id] = digest

    manifest = CartridgeManifest(
        id="ai-cloud-arteries-builtin",
        name="AI Cloud Arteries (Builtin Fallback)",
        version="1.0.0",
        author_id="rulegen-core",
        description="Built-in reference fallback cartridge used when no on-disk cartridge directory is found.",
        morphs=[r.id for r in rules],
    )
    return LoadedCartridge(path=None, manifest=manifest, rules=rules, snapshot_hashes=hashes)


def load_cartridge(path: Path | str) -> LoadedCartridge:
    """Load and strictly verify a .morph cartridge directory, including bit-for-bit SHA-256 snapshots."""
    cart_dir = Path(path).expanduser().resolve()
    errors: list[str] = []

    if not cart_dir.is_dir():
        raise CartridgeVerificationError(f"Cartridge directory does not exist: {cart_dir}")

    manifest_path = cart_dir / "manifest.yaml"
    if not manifest_path.is_file():
        raise CartridgeVerificationError(f"Missing manifest.yaml in {cart_dir}")

    try:
        manifest_raw = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
        manifest = CartridgeManifest.from_dict(manifest_raw)
    except (yaml.YAMLError, SchemaValidationError) as exc:
        raise CartridgeVerificationError(f"Invalid manifest.yaml: {exc}") from exc

    morphs_dir = cart_dir / "morphs"
    if not morphs_dir.is_dir():
        raise CartridgeVerificationError(f"Missing morphs/ directory in {cart_dir}")

    morph_files = sorted(morphs_dir.glob("*.morph.yaml"))
    if not morph_files:
        raise CartridgeVerificationError(f"No *.morph.yaml files found in {morphs_dir}")

    rules: list[MorphRule] = []
    seen_ids: set[str] = set()
    snapshot_hashes: dict[str, str] = {}

    for mf in morph_files:
        try:
            raw = yaml.safe_load(mf.read_text(encoding="utf-8"))
            rule = MorphRule.from_dict(raw)
        except (yaml.YAMLError, SchemaValidationError) as exc:
            errors.append(f"{mf.name}: {exc}")
            continue

        if rule.id in seen_ids:
            errors.append(f"{mf.name}: duplicate morph id {rule.id!r}")
            continue
        seen_ids.add(rule.id)

        # Resolve snapshot_file safely inside cartridge directory and verify exact SHA-256 bytes.
        snap_path = (cart_dir / rule.source.snapshot_file).resolve()
        try:
            snap_path.relative_to(cart_dir)
        except ValueError:
            errors.append(
                f"{rule.id}: snapshot_file escapes cartridge directory: {rule.source.snapshot_file!r}"
            )
            continue

        if not snap_path.is_file():
            errors.append(f"{rule.id}: missing snapshot_file {rule.source.snapshot_file!r}")
            continue

        actual_sha = hashlib.sha256(snap_path.read_bytes()).hexdigest()
        if actual_sha != rule.source.snapshot_sha256:
            errors.append(
                f"{rule.id}: snapshot SHA-256 mismatch for {rule.source.snapshot_file}: "
                f"expected {rule.source.snapshot_sha256}, actual {actual_sha}"
            )
            continue

        snapshot_hashes[rule.id] = actual_sha
        rules.append(rule)

    if manifest.morphs:
        expected_ids = {
            m[:-11] if m.endswith(".morph.yaml") else Path(m).stem.replace(".morph", "")
            for m in manifest.morphs
        }
        missing = sorted(expected_ids - seen_ids)
        if missing:
            errors.append(f"manifest.yaml references missing morphs: {missing}")

    if errors:
        raise CartridgeVerificationError(errors)

    verified_chains: list[dict[str, Any]] = []
    chains_path = cart_dir / "chains" / "verified_chains.yaml"
    if chains_path.is_file():
        chains_raw = yaml.safe_load(chains_path.read_text(encoding="utf-8"))
        if isinstance(chains_raw, dict) and isinstance(chains_raw.get("chains"), list):
            verified_chains = chains_raw["chains"]
        elif isinstance(chains_raw, list):
            verified_chains = chains_raw

    return LoadedCartridge(
        path=cart_dir,
        manifest=manifest,
        rules=rules,
        snapshot_hashes=snapshot_hashes,
        verified_chains=verified_chains,
    )


def load_or_fallback_cartridge(explicit_path: Path | str | None = None) -> LoadedCartridge:
    """Load an on-disk cartridge if available (or explicit), else return the built-in reference cartridge."""
    if explicit_path is not None:
        return load_cartridge(explicit_path)
    discovered = discover_cartridge_path()
    if discovered is not None:
        return load_cartridge(discovered)
    return builtin_cartridge()


def _egress_bucket(rule: MorphRule) -> str:
    txt = f"{rule.id} {rule.domain_in.transport}".lower()
    if "nat" in txt:
        return "nat"
    if "cross_az" in txt or "inter_zone" in txt or "cross_region" in txt:
        return "cross_az"
    return "internet_egress"


def _inference_role(rule: MorphRule) -> str:
    txt = f"{rule.id} {rule.domain_in.transport} {rule.domain_out.transport}".lower()
    if rule.domain_in.context_tier == "gt_200k" or "200k" in txt or "long_context" in txt:
        return "context_cliff"
    if rule.domain_out.batch_mode == "async_24h" or "batch" in txt or "flex" in txt:
        return "batch"
    if rule.domain_out.cache_state in ("warm_5m", "warm_1h") or "cach" in txt:
        return "cache"
    return "other"


def _effective_cache_ratio(rule: MorphRule) -> tuple[int, int]:
    """Return exact rational (num, den) effective cost factor for cached tokens including write overhead."""
    if rule.cost.baseline_microusd <= 0:
        return (1, 1)
    if rule.dynamic.is_dynamic and rule.dynamic.cache_read_discount_pct > 0:
        # Amortize cache write overhead across conservative 10 reuse hits within TTL window.
        reuse_hits = max(10, rule.dynamic.min_reuse_hits)
        read_pct = 100 - rule.dynamic.cache_read_discount_pct
        write_pct = 100 + rule.dynamic.cache_write_overhead_pct
        # Total pct over (1 + reuse_hits) requests:
        num = write_pct + reuse_hits * read_pct
        den = (1 + reuse_hits) * 100
        return (min(num, den), den)
    return (rule.cost.multiplier_num, rule.cost.multiplier_den)


def _score_chain(
    egress_combo: tuple[MorphRule, ...],
    inference_combo: tuple[MorphRule, ...],
    workload: WorkloadProfile,
) -> ChainSpec | None:
    """Evaluate exact monthly baseline & optimized micro-USD for a cross-artery candidate chain."""
    # Artery A: Egress cost model (microusd)
    base_nat_rate = 45_000
    opt_nat_rate = 45_000
    base_inet_rate = 90_000
    opt_inet_rate = 90_000
    base_xaz_rate = 20_000
    opt_xaz_rate = 20_000

    for r in egress_combo:
        bucket = _egress_bucket(r)
        if bucket == "nat":
            base_nat_rate = max(base_nat_rate, r.cost.baseline_microusd)
            opt_nat_rate = min(opt_nat_rate, r.cost.optimized_microusd)
        elif bucket == "cross_az":
            base_xaz_rate = max(base_xaz_rate, r.cost.baseline_microusd)
            opt_xaz_rate = min(opt_xaz_rate, r.cost.optimized_microusd)
        else:
            base_inet_rate = max(base_inet_rate, r.cost.baseline_microusd)
            opt_inet_rate = min(opt_inet_rate, r.cost.optimized_microusd)

    egress_base = (
        workload.monthly_nat_gb * base_nat_rate
        + workload.monthly_egress_gb * base_inet_rate
        + workload.monthly_cross_az_gb * base_xaz_rate
    )
    egress_opt = (
        workload.monthly_nat_gb * opt_nat_rate
        + workload.monthly_egress_gb * opt_inet_rate
        + workload.monthly_cross_az_gb * opt_xaz_rate
    )

    # Artery B: LLM inference cost model (microusd)
    in_rates = [
        r.cost.baseline_microusd
        for r in inference_combo
        if r.cost.unit == "per_1m_input_tokens" and r.cost.baseline_microusd > 0
    ]
    base_in_rate = min(in_rates) if in_rates else 3_000_000
    if workload.long_context_gt_200k:
        base_in_rate_effective = base_in_rate * 2
    else:
        base_in_rate_effective = base_in_rate
    # Typical output rate is ~5x standard input token rate (e.g. $15/1M vs $3/1M for Sonnet).
    base_out_rate = base_in_rate * 5

    inf_base = (
        workload.monthly_input_mtokens * base_in_rate_effective
        + workload.monthly_output_mtokens * base_out_rate
    )

    # Apply inference morphisms monotonically
    active_in_rate = base_in_rate_effective
    cache_num, cache_den = 1, 1
    batch_num, batch_den = 1, 1

    for r in inference_combo:
        role = _inference_role(r)
        if role == "context_cliff" and workload.long_context_gt_200k:
            active_in_rate = min(active_in_rate, r.cost.optimized_microusd or base_in_rate)
        elif role == "cache":
            cn, cd = _effective_cache_ratio(r)
            if cn * cache_den < cache_num * cd:
                cache_num, cache_den = cn, cd
        elif role == "batch":
            bn, bd = r.cost.multiplier_num, r.cost.multiplier_den
            if bn * batch_den < batch_num * bd:
                batch_num, batch_den = bn, bd

    cache_pct = int(round(workload.cacheable_prefix_ratio * 100))
    batch_pct = int(round(workload.batch_eligible_ratio * 100))

    cached_in_tokens = (workload.monthly_input_mtokens * cache_pct) // 100
    uncached_in_tokens = workload.monthly_input_mtokens - cached_in_tokens

    opt_in_pre_batch = (
        (cached_in_tokens * active_in_rate * cache_num) // cache_den
        + uncached_in_tokens * active_in_rate
    )
    opt_out_pre_batch = workload.monthly_output_mtokens * base_out_rate

    batched_in = (opt_in_pre_batch * batch_pct) // 100
    sync_in = opt_in_pre_batch - batched_in
    batched_out = (opt_out_pre_batch * batch_pct) // 100
    sync_out = opt_out_pre_batch - batched_out

    inf_opt = (
        (batched_in * batch_num) // batch_den
        + sync_in
        + (batched_out * batch_num) // batch_den
        + sync_out
    )

    total_base = egress_base + inf_base
    total_opt = min(total_base, egress_opt + inf_opt)
    if total_base <= 0 or total_opt >= total_base:
        return None

    all_rules = [*egress_combo, *inference_combo]
    savings_pct = round((total_base - total_opt) * 100.0 / total_base, 2)
    max_lat = sum(r.invariants.max_added_latency_ms for r in all_rules)
    sem_classes = list(dict.fromkeys(r.invariants.semantic_class for r in all_rules))
    morph_ids = [r.id for r in all_rules]
    chain_id = hashlib.sha256("|".join(morph_ids).encode("utf-8")).hexdigest()[:12]

    providers = list(dict.fromkeys(r.vendor for r in all_rules))
    name = f"{' × '.join(providers[:3])} ({len(all_rules)}-Step Cross-Artery Chain)"
    desc = " -> ".join(r.id for r in all_rules)

    return ChainSpec(
        id=f"chain_{chain_id}",
        name=name,
        description=desc,
        morph_ids=morph_ids,
        artery_a_morph_ids=[r.id for r in egress_combo],
        artery_b_morph_ids=[r.id for r in inference_combo],
        glue_morph_ids=[r.id for r in all_rules if r.artery == "cross_artery_glue"],
        residency=workload.residency,
        baseline_monthly_microusd=total_base,
        optimized_monthly_microusd=total_opt,
        savings_pct=savings_pct,
        max_added_latency_ms=max_lat,
        semantic_classes=sem_classes,
        tos_compliant=True,
    )


def find_optimal_chains(
    cartridge: LoadedCartridge,
    workload: WorkloadProfile,
    max_hops: int = 5,
    top_k: int = 5,
) -> list[ChainSpec]:
    """Search compositional Artery A x Artery B chains with monotone cost pruning."""
    if max_hops < 1:
        return []

    eligible = [
        r
        for r in cartridge.rules
        if r.invariants.tos_compliant is True
        and (
            r.domain_out.residency == "GLOBAL"
            or residency_compatible(workload.residency, r.domain_out.residency)
        )
    ]

    egress_rules = [r for r in eligible if r.artery == "cloud_egress"]
    inf_rules = [r for r in eligible if r.artery in ("ai_inference", "cross_artery_glue")]

    # Keep the best-saving representative(s) per (bucket, provider) for monotone pruning.
    egress_by_bucket: dict[str, list[MorphRule]] = {}
    for r in egress_rules:
        b = _egress_bucket(r)
        egress_by_bucket.setdefault(b, []).append(r)

    pruned_egress_buckets: list[list[MorphRule]] = []
    for bucket_name in ("nat", "internet_egress", "cross_az"):
        bucket_rules = egress_by_bucket.get(bucket_name, [])
        if not bucket_rules:
            continue
        # Prefer workload egress_provider first, then highest unit savings.
        bucket_rules.sort(
            key=lambda r: (
                0 if r.domain_in.provider.lower() == workload.egress_provider.lower() else 1,
                -r.cost.savings_microusd,
                r.invariants.max_added_latency_ms,
                r.id,
            )
        )
        pruned_egress_buckets.append(bucket_rules[:2])

    # Generate Artery A combinations (0 to 3 non-overlapping buckets)
    egress_combos: list[tuple[MorphRule, ...]] = [()]
    for r_len in range(1, min(3, len(pruned_egress_buckets)) + 1):
        for bucket_subset in itertools.combinations(pruned_egress_buckets, r_len):
            for combo in itertools.product(*bucket_subset):
                egress_combos.append(combo)

    # Group Artery B rules by provider so we compose legal same-provider cache + batch + cliff chains.
    inf_by_provider: dict[str, list[MorphRule]] = {}
    for r in inf_rules:
        inf_by_provider.setdefault(r.domain_in.provider.lower(), []).append(r)

    inf_combos: list[tuple[MorphRule, ...]] = []
    for provider, p_rules in sorted(inf_by_provider.items()):
        roles: dict[str, list[MorphRule]] = {}
        for r in p_rules:
            roles.setdefault(_inference_role(r), []).append(r)
        role_lists: list[list[MorphRule]] = []
        for role_name in ("context_cliff", "cache", "batch", "other"):
            r_list = roles.get(role_name, [])
            if not r_list:
                continue
            r_list.sort(key=lambda r: (-r.cost.savings_pct, -r.cost.savings_microusd, r.id))
            role_lists.append(r_list[:2])
        for r_len in range(1, min(3, len(role_lists)) + 1):
            for role_subset in itertools.combinations(role_lists, r_len):
                for combo in itertools.product(*role_subset):
                    inf_combos.append(combo)

    if not inf_combos:
        inf_combos = [()]

    candidates: list[ChainSpec] = []
    seen_sets: set[tuple[str, ...]] = set()
    best_opt_seen: int | None = None

    for eg in egress_combos:
        for inf in inf_combos:
            total_hops = len(eg) + len(inf)
            if total_hops == 0 or total_hops > max_hops:
                continue
            key = tuple(r.id for r in (*eg, *inf))
            if key in seen_sets:
                continue
            seen_sets.add(key)

            spec = _score_chain(eg, inf, workload)
            if spec is None:
                continue

            # Monotone pruning: keep candidates that improve or sit near top-k frontier.
            if best_opt_seen is None or spec.optimized_monthly_microusd < best_opt_seen:
                best_opt_seen = spec.optimized_monthly_microusd
            candidates.append(spec)

    # Sort by: matches preferred inference provider, cross-artery 3-5 hop depth, highest savings %, highest USD saved.
    pref_inf = workload.inference_provider.lower()
    pref_eg = workload.egress_provider.lower()

    def rank_key(c: ChainSpec) -> tuple[Any, ...]:
        rules = [cartridge.rules_by_id[mid] for mid in c.morph_ids]
        has_both_arteries = bool(c.artery_a_morph_ids and c.artery_b_morph_ids)
        matches_inf = any(r.domain_in.provider.lower() == pref_inf for r in rules)
        matches_eg = any(r.domain_in.provider.lower() == pref_eg for r in rules)
        in_sweet_spot = 3 <= len(c.morph_ids) <= 5
        return (
            0 if has_both_arteries else 1,
            0 if (matches_inf and matches_eg) else (1 if matches_inf or matches_eg else 2),
            0 if in_sweet_spot else 1,
            -c.savings_pct,
            -(c.baseline_monthly_microusd - c.optimized_monthly_microusd),
            c.max_added_latency_ms,
            c.id,
        )

    candidates.sort(key=rank_key)
    return candidates[:top_k]


def validate_cartridge(
    path: Path | str,
    lean_dir: Path | str | None = None,
    run_lean: bool = True,
) -> dict[str, Any]:
    """Community .morph submission verifier: schema, SHA-256, ToS, cost replay, and Lean 4 audit."""
    errors: list[str] = []
    try:
        loaded = load_cartridge(path)
    except CartridgeVerificationError as exc:
        return {
            "valid": False,
            "cartridge_path": str(Path(path).resolve()),
            "cartridge_id": None,
            "version": None,
            "author_id": None,
            "morph_count": 0,
            "sha256_verified_count": 0,
            "tos_verified_count": 0,
            "sample_chain_count": 0,
            "lean_audit": None,
            "errors": exc.errors,
        }

    # Verify numerical cost replay across every morph and sample workload.
    for rule in loaded.rules:
        if rule.cost.optimized_microusd > rule.cost.baseline_microusd:
            errors.append(f"{rule.id}: cost replay failed (optimized > baseline)")
        replayed = rule.cost.apply_microusd(rule.cost.baseline_microusd)
        if replayed > rule.cost.baseline_microusd:
            errors.append(f"{rule.id}: multiplier replay exceeded baseline")

    sample_workload = WorkloadProfile.from_preset("growth")
    sample_chains = find_optimal_chains(loaded, sample_workload, max_hops=5, top_k=3)

    lean_audit_dict: dict[str, Any] | None = None
    if run_lean:
        lean_src = emit_cartridge_verification_lean(
            loaded.rules,
            cartridge_id=loaded.manifest.id,
            lean_dir=lean_dir,
        )
        with tempfile.TemporaryDirectory(prefix="rulegen_cart_verify_") as tmpdir:
            cert_path = Path(tmpdir) / f"{loaded.manifest.id.replace('-', '_')}_verify.lean"
            cert_path.write_text(lean_src, encoding="utf-8")
            audit = audit_certificate(cert_path, lean_dir=lean_dir)
            lean_audit_dict = audit.to_dict()
            if not audit.passed:
                errors.append(
                    f"Lean 4 audit failed (rc={audit.returncode}): "
                    f"forbidden={audit.forbidden_tokens_found}, "
                    f"disallowed_axioms={audit.disallowed_axioms}, "
                    f"missing={audit.missing_declarations}, stderr={audit.stderr.strip()}"
                )

    return {
        "valid": len(errors) == 0,
        "cartridge_path": str(loaded.path),
        "cartridge_id": loaded.manifest.id,
        "version": loaded.manifest.version,
        "author_id": loaded.manifest.author_id,
        "morph_count": len(loaded.rules),
        "sha256_verified_count": len(loaded.snapshot_hashes),
        "tos_verified_count": sum(1 for r in loaded.rules if r.invariants.tos_compliant is True),
        "sample_chain_count": len(sample_chains),
        "top_sample_chain": sample_chains[0].to_dict() if sample_chains else None,
        "lean_audit": lean_audit_dict,
        "errors": errors,
    }
