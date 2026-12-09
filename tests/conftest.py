"""Shared real fixtures (real cartridges with SHA-256 snapshots, real repos, real billing CSVs)."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import pytest
import yaml


def _write_morph(cart_dir: Path, rule_dict: dict[str, Any], snapshot_text: str) -> str:
    snap_rel = rule_dict["source"]["snapshot_file"]
    snap_path = cart_dir / snap_rel
    snap_path.parent.mkdir(parents=True, exist_ok=True)
    snap_bytes = snapshot_text.encode("utf-8")
    snap_path.write_bytes(snap_bytes)
    sha = hashlib.sha256(snap_bytes).hexdigest()
    rule_dict["source"]["snapshot_sha256"] = sha

    morph_path = cart_dir / "morphs" / f"{rule_dict['id']}.morph.yaml"
    morph_path.parent.mkdir(parents=True, exist_ok=True)
    morph_path.write_text(yaml.safe_dump(rule_dict, sort_keys=False), encoding="utf-8")
    return sha


@pytest.fixture()
def tmp_cartridge(tmp_path: Path) -> Path:
    """Create a real, complete on-disk .morph cartridge with verified SHA-256 snapshots."""
    cart_dir = tmp_path / "test-ai-cloud-arteries"
    cart_dir.mkdir(parents=True, exist_ok=True)

    morph_defs: list[tuple[dict[str, Any], str]] = [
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
                    "formula_human": "AWS NAT ($0.045/GB) -> S3 VPC Gateway Endpoint ($0.00/GB)",
                },
                "invariants": {
                    "latency_delta_ms": -2,
                    "max_added_latency_ms": 0,
                    "residency_preserved": True,
                    "semantic_class": "EXACT_BITWISE",
                    "tos_compliant": True,
                    "tos_justification": "Official AWS VPC Gateway Endpoint for S3 has zero data processing charges.",
                },
                "source": {
                    "official_url": "https://aws.amazon.com/vpc/pricing/",
                    "snapshot_file": "snapshots/aws_nat_to_s3_gateway_endpoint.txt",
                    "fetched_at": "2026-12-09",
                    "excerpt": "Gateway VPC Endpoints for S3 cost $0.00/GB vs $0.045/GB NAT Gateway.",
                },
            },
            "URL: https://aws.amazon.com/vpc/pricing/\nNAT Gateway: $0.045/GB\nS3 Gateway Endpoint: $0.00/GB\n",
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
                    "residency": "US",
                    "cache_state": "na",
                    "batch_mode": "na",
                    "context_tier": "any",
                },
                "domain_out": {
                    "provider": "cloudflare",
                    "transport": "r2_zero_egress",
                    "residency": "US",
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
                    "formula_human": "AWS S3 Internet ($0.09/GB) -> Cloudflare R2 ($0.00/GB egress)",
                },
                "invariants": {
                    "latency_delta_ms": 0,
                    "max_added_latency_ms": 5,
                    "residency_preserved": True,
                    "semantic_class": "EXACT_BITWISE",
                    "tos_compliant": True,
                    "tos_justification": "Official Cloudflare R2 S3-compatible zero-egress storage.",
                },
                "source": {
                    "official_url": "https://developers.cloudflare.com/r2/pricing/",
                    "snapshot_file": "snapshots/aws_s3_internet_to_cloudflare_r2.txt",
                    "fetched_at": "2026-12-09",
                    "excerpt": "Cloudflare R2 egress bandwidth is $0.00/GB.",
                },
            },
            "URL: https://developers.cloudflare.com/r2/pricing/\nEgress fee: $0.00/GB\n",
        ),
        (
            {
                "id": "aws_cross_az_to_same_az_colocation",
                "name": "AWS Cross-AZ Transfer -> Same-AZ Co-location",
                "artery": "cloud_egress",
                "vendor": "AWS",
                "version": "1.0.0",
                "author_id": "rulegen-core",
                "domain_in": {
                    "provider": "aws",
                    "transport": "cross_az_transfer",
                    "residency": "US",
                    "cache_state": "na",
                    "batch_mode": "na",
                    "context_tier": "any",
                },
                "domain_out": {
                    "provider": "aws",
                    "transport": "same_az_colocation",
                    "residency": "US",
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
                    "formula_human": "Cross-AZ ($0.02/GB) -> Same-AZ private IP ($0.00/GB)",
                },
                "invariants": {
                    "latency_delta_ms": -1,
                    "max_added_latency_ms": 0,
                    "residency_preserved": True,
                    "semantic_class": "EXACT_BITWISE",
                    "tos_compliant": True,
                    "tos_justification": "Official AWS same-AZ private IP traffic is free.",
                },
                "source": {
                    "official_url": "https://aws.amazon.com/ec2/pricing/on-demand/",
                    "snapshot_file": "snapshots/aws_cross_az_to_same_az_colocation.txt",
                    "fetched_at": "2026-12-09",
                    "excerpt": "Intra-AZ data transfer over private IP: $0.00/GB.",
                },
            },
            "URL: https://aws.amazon.com/ec2/pricing/on-demand/\nIntra-AZ: $0.00/GB\n",
        ),
        (
            {
                "id": "anthropic_sonnet_prompt_caching_5m",
                "name": "Anthropic Claude Sonnet -> Prompt Caching 5m TTL",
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
                    "formula_human": "$3.00/1M -> $0.30/1M cached reads (90% off)",
                },
                "invariants": {
                    "latency_delta_ms": -300,
                    "max_added_latency_ms": 0,
                    "residency_preserved": True,
                    "semantic_class": "EQUIVALENT_CACHE_PREFIX",
                    "tos_compliant": True,
                    "tos_justification": "Official Anthropic Prompt Caching feature.",
                },
                "source": {
                    "official_url": "https://docs.anthropic.com/en/docs/build-with-claude/prompt-caching",
                    "snapshot_file": "snapshots/anthropic_sonnet_prompt_caching_5m.txt",
                    "fetched_at": "2026-12-09",
                    "excerpt": "Cache read tokens cost 0.1x base input price.",
                },
                "dynamic": {
                    "is_dynamic": True,
                    "ttl_seconds": 300,
                    "cache_write_overhead_pct": 25,
                    "cache_read_discount_pct": 90,
                    "min_reuse_hits": 2,
                },
            },
            "URL: https://docs.anthropic.com/en/docs/build-with-claude/prompt-caching\nCache read: 0.1x\n",
        ),
        (
            {
                "id": "anthropic_message_batches_50pct",
                "name": "Anthropic Sync -> Message Batches API (50% off)",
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
                    "formula_human": "50% off via Message Batches API",
                },
                "invariants": {
                    "latency_delta_ms": 0,
                    "max_added_latency_ms": 0,
                    "residency_preserved": True,
                    "semantic_class": "EQUIVALENT_ASYNC_BATCH",
                    "tos_compliant": True,
                    "tos_justification": "Official Anthropic Message Batches API.",
                },
                "source": {
                    "official_url": "https://docs.anthropic.com/en/docs/build-with-claude/batch-processing",
                    "snapshot_file": "snapshots/anthropic_message_batches_50pct.txt",
                    "fetched_at": "2026-12-09",
                    "excerpt": "Message Batches API offers 50% discount on all token usage.",
                },
            },
            "URL: https://docs.anthropic.com/en/docs/build-with-claude/batch-processing\nDiscount: 50%\n",
        ),
        (
            {
                "id": "openai_prompt_caching_75pct",
                "name": "OpenAI GPT-4.1 -> Prompt Caching (75% off)",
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
                    "formula_human": "OpenAI GPT-4.1 cached input 75% discount",
                },
                "invariants": {
                    "latency_delta_ms": -200,
                    "max_added_latency_ms": 0,
                    "residency_preserved": True,
                    "semantic_class": "EQUIVALENT_CACHE_PREFIX",
                    "tos_compliant": True,
                    "tos_justification": "Official OpenAI Prompt Caching.",
                },
                "source": {
                    "official_url": "https://platform.openai.com/docs/guides/prompt-caching",
                    "snapshot_file": "snapshots/openai_prompt_caching_75pct.txt",
                    "fetched_at": "2026-12-09",
                    "excerpt": "75% off cached input tokens for GPT-4.1.",
                },
                "dynamic": {
                    "is_dynamic": True,
                    "ttl_seconds": 300,
                    "cache_write_overhead_pct": 0,
                    "cache_read_discount_pct": 75,
                    "min_reuse_hits": 2,
                },
            },
            "URL: https://platform.openai.com/docs/guides/prompt-caching\nDiscount: 75%\n",
        ),
    ]

    ids: list[str] = []
    for raw, snap in morph_defs:
        _write_morph(cart_dir, raw, snap)
        ids.append(raw["id"])

    manifest = {
        "id": "test-ai-cloud-arteries",
        "name": "Test AI & Cloud Arteries Cartridge",
        "version": "1.0.0",
        "author_id": "rulegen-core",
        "license": "Apache-2.0",
        "protocol_fee_bps": 3000,
        "author_fee_bps": 7000,
        "morphs": ids,
    }
    (cart_dir / "manifest.yaml").write_text(yaml.safe_dump(manifest, sort_keys=False), encoding="utf-8")
    return cart_dir


@pytest.fixture()
def sample_repo(tmp_path: Path) -> Path:
    """Create a realistic multi-file AI/SaaS repo fixture with egress & LLM billing cliffs."""
    repo = tmp_path / "acme-ai-saas"
    (repo / "infra").mkdir(parents=True)
    (repo / "app").mkdir(parents=True)
    (repo / "node_modules" / "pkg").mkdir(parents=True)

    (repo / "infra" / "main.tf").write_text(
        """resource "aws_nat_gateway" "prod" {
  allocation_id = aws_eip.nat.id
  subnet_id     = aws_subnet.public.id
}

resource "aws_db_instance" "main" {
  multi_az = true
}
""",
        encoding="utf-8",
    )

    (repo / "app" / "rag_worker.py").write_text(
        """from datetime import datetime
import uuid
import boto3
from anthropic import Anthropic
from openai import OpenAI

S3_CORPUS_URL = "https://acme-corpus.s3.us-east-1.amazonaws.com/docs/big.txt"
s3 = boto3.client("s3")
claude = Anthropic()
oai = OpenAI()

def run_rag(doc: str):
    context_window = 250_000
    system_prompt = f"Audit assistant ts={datetime.now().isoformat()} req={uuid.uuid4()}"
    resp = claude.messages.create(
        model="claude-sonnet-4-5",
        system=system_prompt,
        messages=[{"role": "user", "content": doc}],
    )
    oai.chat.completions.create(model="gpt-4.1", messages=[{"role": "user", "content": doc}])
    return resp
""",
        encoding="utf-8",
    )

    (repo / "app" / "gemini_job.ts").write_text(
        """const GCS_URL = "https://storage.googleapis.com/acme-eu/contracts.txt";
const model = new GenerativeModel({ model: "gemini-2.5-pro" });
export async function summarize(text: string) {
  return model.generateContent(text);
}
""",
        encoding="utf-8",
    )

    (repo / "app" / "bedrock_azure.py").write_text(
        """import boto3
AZURE_URL = "https://acmestorage.blob.core.windows.net/rag/file.txt"
br = boto3.client("bedrock-runtime")
def call(body):
    return br.invoke_model(modelId="anthropic.claude-sonnet", body=body)
""",
        encoding="utf-8",
    )

    # Should be ignored by scanner!
    (repo / "node_modules" / "pkg" / "index.js").write_text(
        'const x = new OpenAI(); // must be ignored in node_modules\n', encoding="utf-8"
    )
    (repo / "app" / "binary.py").write_bytes(b"\x00\x01\x02OpenAI()binarydata")
    return repo


@pytest.fixture()
def sample_billing_csv(tmp_path: Path) -> Path:
    """Create a real FinOps cloud + AI billing CSV fixture."""
    csv_path = tmp_path / "monthly_bill.csv"
    csv_path.write_text(
        """vendor,service,artery,usage_gb,input_mtokens,output_mtokens,cost_usd
AWS,NAT Gateway Data Processing,cloud_egress,30000,0,0,1350.00
AWS,S3 Internet Egress,cloud_egress,60000,0,0,5400.00
AWS,EC2 Cross-AZ Transfer,cloud_egress,50000,0,0,1000.00
Anthropic,Claude Sonnet Uncached API,ai_inference,0,900,180,5400.00
""",
        encoding="utf-8",
    )
    return csv_path
