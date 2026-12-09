"""Static repository and billing CSV scanner detecting legal cloud egress & AI inference savings."""

from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path
import re
from typing import Any

from .cartridge import LoadedCartridge, find_optimal_chains, load_or_fallback_cartridge
from .lean_emit import audit_certificate, emit_certificate
from .schema import MICROUSD_PER_USD, ScanFinding, ScanReport, WorkloadProfile

IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "dist",
        "build",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".lake",
        ".wrangler",
        ".next",
        ".nuxt",
        "target",
        "vendor",
        ".swarm-wt",
    }
)

SCANNABLE_EXTS: frozenset[str] = frozenset(
    {
        ".py",
        ".ts",
        ".tsx",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".tf",
        ".hcl",
        ".yaml",
        ".yml",
        ".env",
        ".example",
        ".toml",
        ".json",
    }
)

SCANNABLE_NAMES: frozenset[str] = frozenset(
    {"Dockerfile", "docker-compose.yml", "docker-compose.yaml", ".env.example"}
)

MAX_FILE_BYTES = 2 * 1024 * 1024

_PATTERNS: list[dict[str, Any]] = [
    {
        "pattern_id": "aws_nat_gateway_egress",
        "regex": re.compile(r"\b(?:aws_nat_gateway|AWS::EC2::NatGateway|nat_gateway_id|create_nat_gateway)\b"),
        "artery": "cloud_egress",
        "vendor": "AWS",
        "severity": "high",
        "recommended_morphs": ["aws_nat_to_s3_gateway_endpoint", "aws_nat_to_dynamodb_gateway_endpoint"],
        "message": "AWS NAT Gateway charges $0.045/GB; route S3/DynamoDB via $0.00/GB VPC Gateway Endpoints.",
    },
    {
        "pattern_id": "aws_s3_internet_egress",
        "regex": re.compile(
            r"(?:s3[.-][a-z0-9-]+\.amazonaws\.com|s3\.amazonaws\.com|boto3\.client\(\s*['\"]s3['\"]|new\s+S3Client\()"
        ),
        "artery": "cloud_egress",
        "vendor": "AWS",
        "severity": "high",
        "recommended_morphs": [
            "aws_nat_to_s3_gateway_endpoint",
            "aws_s3_internet_to_cloudflare_r2",
            "aws_s3_to_cloudfront",
        ],
        "message": "AWS S3 egress detected ($0.09/GB internet / $0.045/GB via NAT); eligible for VPC Gateway Endpoint, CloudFront, or R2 ($0/GB).",
    },
    {
        "pattern_id": "aws_cross_az_transfer",
        "regex": re.compile(r"\b(?:multi_az\s*=\s*true|availability_zones\s*=|cross_az|inter_az_transfer)\b", re.IGNORECASE),
        "artery": "cloud_egress",
        "vendor": "AWS",
        "severity": "medium",
        "recommended_morphs": ["aws_cross_az_to_same_az_colocation"],
        "message": "Cross-AZ transfer pattern ($0.02/GB round-trip); evaluate same-AZ compute co-location ($0/GB).",
    },
    {
        "pattern_id": "gcp_gcs_egress",
        "regex": re.compile(r"(?:storage\.googleapis\.com|google\.cloud\.storage|google_storage_bucket)"),
        "artery": "cloud_egress",
        "vendor": "GCP",
        "severity": "high",
        "recommended_morphs": ["gcp_gcs_to_private_google_access", "gcp_gcs_to_cloudflare_r2"],
        "message": "GCP Cloud Storage egress ($0.12/GB NA/EU); eligible for Private Google Access or R2 zero-egress.",
    },
    {
        "pattern_id": "azure_blob_egress",
        "regex": re.compile(r"(?:\.blob\.core\.windows\.net|BlobServiceClient|azurerm_storage_account)"),
        "artery": "cloud_egress",
        "vendor": "Azure",
        "severity": "high",
        "recommended_morphs": ["azure_blob_to_private_endpoint", "azure_blob_to_cloudflare_r2"],
        "message": "Azure Blob egress ($0.087/GB); eligible for Azure Private Endpoint or R2 zero-egress.",
    },
    {
        "pattern_id": "openai_uncached_sync_inference",
        "regex": re.compile(r"(?:\b(?:Async)?OpenAI\s*\(|chat\.completions\.create\s*\(|responses\.create\s*\()"),
        "artery": "ai_inference",
        "vendor": "OpenAI",
        "severity": "high",
        "recommended_morphs": ["openai_prompt_caching_75pct", "openai_batch_api_50pct"],
        "message": "OpenAI synchronous inference detected; verify canonical prefix caching (50%-75% off) and Batch API (50% off).",
        "suppress_if_file_has": re.compile(r"\bbatches\.create\b"),
    },
    {
        "pattern_id": "anthropic_missing_prompt_cache",
        "regex": re.compile(r"(?:\b(?:Async)?Anthropic\s*\(|messages\.create\s*\()"),
        "artery": "ai_inference",
        "vendor": "Anthropic",
        "severity": "high",
        "recommended_morphs": ["anthropic_sonnet_prompt_caching_5m", "anthropic_message_batches_50pct"],
        "message": "Anthropic Claude API call without explicit cache_control ephemeral breakpoints (misses 90% read discount) or Message Batches (50% off).",
        "suppress_if_file_has": re.compile(r"cache_control"),
    },
    {
        "pattern_id": "gemini_missing_context_cache",
        "regex": re.compile(r"(?:\bGenerativeModel\s*\(|genai\.Client\s*\(|vertexai\.init\s*\(|\.generate_content\s*\()"),
        "artery": "ai_inference",
        "vendor": "Google",
        "severity": "high",
        "recommended_morphs": ["gemini_context_caching_75pct", "gemini_batch_api_50pct"],
        "message": "Gemini / Vertex AI call without CachedContent or Batch API (misses 75% cache + 50% batch discounts).",
        "suppress_if_file_has": re.compile(r"(?:CachedContent|cached_content)"),
    },
    {
        "pattern_id": "aws_bedrock_uncached_inference",
        "regex": re.compile(r"(?:bedrock-runtime|invoke_model\s*\(|\.converse\s*\()"),
        "artery": "ai_inference",
        "vendor": "AWS Bedrock",
        "severity": "high",
        "recommended_morphs": ["aws_bedrock_prompt_caching", "aws_bedrock_batch_inference", "aws_ec2_to_bedrock_privatelink"],
        "message": "AWS Bedrock runtime call detected; enable Bedrock Prompt Caching, Batch Inference, and VPC PrivateLink.",
    },
    {
        "pattern_id": "long_context_200k_cliff_risk",
        "regex": re.compile(
            r"(?:200_?000|250_?000|300_?000|500_?000|1_?000_?000|long_context|context_window\s*[>=]\s*200)",
            re.IGNORECASE,
        ),
        "artery": "cross_artery_glue",
        "vendor": "Multi-Vendor",
        "severity": "critical",
        "recommended_morphs": ["alper_context_cliff_prefix_glue"],
        "message": "Potential >200K long-context 2x pricing cliff detected; Alper sub-200K lossless chunking glue eliminates 2x surcharge.",
    },
]

_VOLATILE_CALL_RE = re.compile(
    r"(?:datetime\.(?:now|utcnow)\s*\(|time\.time\s*\(|uuid\.uuid4\s*\(|Date\.now\s*\(|new\s+Date\s*\(|crypto\.randomUUID\s*\()"
)
_PROMPT_CTX_RE = re.compile(
    r"(?:system_?prompt|system\s*[:=]|role[\"']?\s*[:=]\s*[\"']system|instructions?\s*[:=]|prompt\s*[:=])",
    re.IGNORECASE,
)


def _is_scannable_file(path: Path) -> bool:
    if path.name in SCANNABLE_NAMES or path.name.startswith("Dockerfile."):
        return True
    if path.suffix.lower() in SCANNABLE_EXTS:
        return True
    if path.name.endswith(".env.example"):
        return True
    return False


def _is_binary(path: Path) -> bool:
    try:
        chunk = path.read_bytes()[:4096]
    except OSError:
        return True
    return b"\x00" in chunk


def _iter_target_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    files: list[Path] = []
    for item in sorted(target.rglob("*")):
        if any(part in IGNORED_DIRS for part in item.parts):
            continue
        if not item.is_file():
            continue
        if not _is_scannable_file(item):
            continue
        try:
            if item.stat().st_size > MAX_FILE_BYTES:
                continue
        except OSError:
            continue
        if _is_binary(item):
            continue
        files.append(item)
    return files


def scan_codebase(target: Path | str) -> list[ScanFinding]:
    """Statically scan a repository or file for cloud egress & LLM inference billing cliffs."""
    root = Path(target).expanduser().resolve()
    if not root.exists():
        raise FileNotFoundError(f"Scan target does not exist: {root}")

    findings: list[ScanFinding] = []
    seen_file_patterns: set[tuple[str, int, str]] = set()
    has_s3_usage = False
    has_s3_vpc_endpoint = False
    first_s3_loc: tuple[str, int, str] | None = None

    for fpath in _iter_target_files(root):
        try:
            text = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = str(fpath.relative_to(root)) if root.is_dir() else fpath.name
        lines = text.splitlines()

        if "aws_vpc_endpoint" in text and "s3" in text.lower():
            has_s3_vpc_endpoint = True

        # Check standard regex patterns.
        for spec in _PATTERNS:
            suppress = spec.get("suppress_if_file_has")
            if suppress is not None and suppress.search(text):
                continue
            rx = spec["regex"]
            for lineno, line in enumerate(lines, start=1):
                if rx.search(line):
                    pid = spec["pattern_id"]
                    key = (rel, lineno, pid)
                    if key in seen_file_patterns:
                        continue
                    seen_file_patterns.add(key)
                    if pid == "aws_s3_internet_egress":
                        has_s3_usage = True
                        if first_s3_loc is None:
                            first_s3_loc = (rel, lineno, line.strip()[:140])
                    findings.append(
                        ScanFinding(
                            file=rel,
                            line=lineno,
                            pattern_id=pid,
                            artery=spec["artery"],
                            vendor=spec["vendor"],
                            severity=spec["severity"],
                            snippet=line.strip()[:140],
                            recommended_morphs=list(spec["recommended_morphs"]),
                            message=spec["message"],
                        )
                    )
                    break  # One representative hit per pattern per file keeps reports crisp.

        # Detect cache-busting volatile calls injected into system prompts (window of +/- 3 lines).
        for idx, line in enumerate(lines):
            if _VOLATILE_CALL_RE.search(line):
                window = "\n".join(lines[max(0, idx - 3) : min(len(lines), idx + 4)])
                if _PROMPT_CTX_RE.search(window):
                    key = (rel, idx + 1, "cache_busting_volatile_system_prompt")
                    if key not in seen_file_patterns:
                        seen_file_patterns.add(key)
                        findings.append(
                            ScanFinding(
                                file=rel,
                                line=idx + 1,
                                pattern_id="cache_busting_volatile_system_prompt",
                                artery="cross_artery_glue",
                                vendor="Multi-Vendor",
                                severity="critical",
                                snippet=line.strip()[:140],
                                recommended_morphs=[
                                    "alper_context_cliff_prefix_glue",
                                    "anthropic_sonnet_prompt_caching_5m",
                                    "openai_prompt_caching_75pct",
                                ],
                                message=(
                                    "Cache-busting volatile timestamp/UUID inside system prompt prevents "
                                    "Prompt Cache prefix hits (loses 75%-90% input discount); relocate via Alper prefix proxy."
                                ),
                            )
                        )

    if has_s3_usage and not has_s3_vpc_endpoint and first_s3_loc is not None:
        rel, lineno, snippet = first_s3_loc
        findings.append(
            ScanFinding(
                file=rel,
                line=lineno,
                pattern_id="aws_missing_s3_vpc_gateway_endpoint",
                artery="cloud_egress",
                vendor="AWS",
                severity="high",
                snippet=snippet,
                recommended_morphs=["aws_nat_to_s3_gateway_endpoint"],
                message="S3 access detected across repository without any Terraform/IaC aws_vpc_endpoint for S3 ($0/GB).",
            )
        )

    return findings


def _parse_float(raw: Any, default: float = 0.0) -> float:
    if raw is None:
        return default
    s = str(raw).strip().replace("$", "").replace(",", "")
    if not s:
        return default
    try:
        return float(s)
    except ValueError:
        return default


def parse_billing_csv(csv_path: Path | str) -> dict[str, Any]:
    """Parse a cloud + LLM billing CSV into structured monthly spend and volume metrics."""
    path = Path(csv_path).expanduser().resolve()
    if not path.is_file():
        raise FileNotFoundError(f"Billing CSV not found: {path}")

    total_usd = 0.0
    egress_usd = 0.0
    inference_usd = 0.0
    egress_gb = 0.0
    nat_gb = 0.0
    cross_az_gb = 0.0
    input_tokens = 0.0
    output_tokens = 0.0
    rows = 0
    detected_egress_provider = "aws"
    detected_inference_provider = "anthropic"

    with path.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            rows += 1
            norm = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
            service = (
                norm.get("service")
                or norm.get("product")
                or norm.get("line_item")
                or norm.get("description")
                or ""
            ).lower()
            vendor = (norm.get("vendor") or norm.get("provider") or service).lower()
            artery = norm.get("artery", "").lower()
            cost = _parse_float(
                norm.get("cost_usd")
                or norm.get("unblended_cost")
                or norm.get("amount_usd")
                or norm.get("amount")
                or norm.get("cost")
            )
            gb = _parse_float(norm.get("usage_gb") or norm.get("gb") or norm.get("transfer_gb"))
            in_tok = _parse_float(norm.get("input_tokens") or norm.get("prompt_tokens"))
            out_tok = _parse_float(norm.get("output_tokens") or norm.get("completion_tokens"))
            in_mtok = _parse_float(norm.get("input_mtokens") or norm.get("monthly_input_mtokens"))
            out_mtok = _parse_float(norm.get("output_mtokens") or norm.get("monthly_output_mtokens"))

            total_usd += cost
            is_egress = artery == "cloud_egress" or any(
                k in service for k in ("nat", "egress", "transfer", "s3", "gcs", "blob", "cloudfront", "bandwidth")
            )
            is_inf = artery == "ai_inference" or any(
                k in f"{vendor} {service}" for k in ("anthropic", "claude", "openai", "gpt", "gemini", "vertex", "bedrock", "token", "llm")
            )

            if is_egress:
                egress_usd += cost
                if "gcp" in vendor or "google" in vendor or "gcs" in service:
                    detected_egress_provider = "gcp"
                elif "azure" in vendor or "blob" in service:
                    detected_egress_provider = "azure"
                if "nat" in service:
                    nat_gb += gb if gb > 0 else (cost / 0.045 if cost > 0 else 0.0)
                elif "cross-az" in service or "cross_az" in service or "inter-az" in service:
                    cross_az_gb += gb if gb > 0 else (cost / 0.02 if cost > 0 else 0.0)
                else:
                    egress_gb += gb if gb > 0 else (cost / 0.09 if cost > 0 else 0.0)

            if is_inf:
                inference_usd += cost
                if "openai" in f"{vendor} {service}" or "gpt" in service:
                    detected_inference_provider = "openai"
                elif "gemini" in f"{vendor} {service}" or "vertex" in f"{vendor} {service}":
                    detected_inference_provider = "google"
                elif "anthropic" in f"{vendor} {service}" or "claude" in service:
                    detected_inference_provider = "anthropic"
                if in_mtok > 0:
                    input_tokens += in_mtok * 1_000_000
                elif in_tok > 0:
                    input_tokens += in_tok
                elif cost > 0:
                    # Conservative estimate when CSV only provides USD cost: assume 65% input at $3/1M.
                    input_tokens += (cost * 0.65 / 3.0) * 1_000_000
                if out_mtok > 0:
                    output_tokens += out_mtok * 1_000_000
                elif out_tok > 0:
                    output_tokens += out_tok
                elif cost > 0:
                    output_tokens += (cost * 0.35 / 15.0) * 1_000_000

    return {
        "csv_path": str(path),
        "rows_parsed": rows,
        "total_monthly_usd": round(total_usd, 2),
        "egress_monthly_usd": round(egress_usd, 2),
        "inference_monthly_usd": round(inference_usd, 2),
        "estimated_egress_gb": int(round(egress_gb)),
        "estimated_nat_gb": int(round(nat_gb)),
        "estimated_cross_az_gb": int(round(cross_az_gb)),
        "estimated_input_mtokens": max(1, int(round(input_tokens / 1_000_000))) if input_tokens > 0 else 0,
        "estimated_output_mtokens": max(1, int(round(output_tokens / 1_000_000))) if output_tokens > 0 else 0,
        "egress_provider": detected_egress_provider,
        "inference_provider": detected_inference_provider,
    }


def _derive_workload(
    findings: list[ScanFinding],
    csv_summary: dict[str, Any] | None,
    preset: str,
) -> WorkloadProfile:
    base = WorkloadProfile.from_preset(preset)
    vendors = {f.vendor.lower() for f in findings}
    pids = {f.pattern_id for f in findings}

    inf_provider = base.inference_provider
    if "openai" in vendors:
        inf_provider = "openai"
    if "google" in vendors:
        inf_provider = "google"
    if "anthropic" in vendors:
        inf_provider = "anthropic"

    eg_provider = base.egress_provider
    if "gcp" in vendors:
        eg_provider = "gcp"
    elif "azure" in vendors:
        eg_provider = "azure"
    elif "aws" in vendors:
        eg_provider = "aws"

    long_ctx = "long_context_200k_cliff_risk" in pids

    if csv_summary:
        return WorkloadProfile(
            name=f"{preset}+csv",
            residency=base.residency,
            monthly_egress_gb=max(1, csv_summary["estimated_egress_gb"]) if csv_summary["estimated_egress_gb"] > 0 else base.monthly_egress_gb,
            monthly_nat_gb=csv_summary["estimated_nat_gb"],
            monthly_cross_az_gb=csv_summary["estimated_cross_az_gb"],
            monthly_input_mtokens=max(1, csv_summary["estimated_input_mtokens"]) if csv_summary["estimated_input_mtokens"] > 0 else base.monthly_input_mtokens,
            monthly_output_mtokens=max(1, csv_summary["estimated_output_mtokens"]) if csv_summary["estimated_output_mtokens"] > 0 else base.monthly_output_mtokens,
            cacheable_prefix_ratio=base.cacheable_prefix_ratio,
            batch_eligible_ratio=base.batch_eligible_ratio,
            long_context_gt_200k=long_ctx,
            egress_provider=csv_summary["egress_provider"],
            inference_provider=csv_summary["inference_provider"],
        )

    return WorkloadProfile(
        name=base.name,
        residency=base.residency,
        monthly_egress_gb=base.monthly_egress_gb,
        monthly_nat_gb=base.monthly_nat_gb,
        monthly_cross_az_gb=base.monthly_cross_az_gb,
        monthly_input_mtokens=base.monthly_input_mtokens,
        monthly_output_mtokens=base.monthly_output_mtokens,
        cacheable_prefix_ratio=base.cacheable_prefix_ratio,
        batch_eligible_ratio=base.batch_eligible_ratio,
        long_context_gt_200k=long_ctx,
        egress_provider=eg_provider,
        inference_provider=inf_provider,
    )


def run_scan(
    target: Path | str,
    *,
    billing_csv: Path | str | None = None,
    cartridge_path: Path | str | None = None,
    lean_dir: Path | str | None = None,
    emit_cert_dir: Path | str | None = None,
    json_out: Path | str | None = None,
    workload_preset: str = "growth",
) -> ScanReport:
    """Run full codebase + optional billing CSV scan, chain synthesis, and optional Lean 4 certification."""
    cartridge: LoadedCartridge = load_or_fallback_cartridge(cartridge_path)
    findings = scan_codebase(target)
    csv_summary = parse_billing_csv(billing_csv) if billing_csv is not None else None
    workload = _derive_workload(findings, csv_summary, workload_preset)

    chains = find_optimal_chains(cartridge, workload, max_hops=5, top_k=5)
    top_chain = chains[0] if chains else None

    alper_triggers = {
        f.pattern_id
        for f in findings
        if f.pattern_id in ("cache_busting_volatile_system_prompt", "long_context_200k_cliff_risk")
    }
    alper_gap_detected = bool(alper_triggers)
    if alper_gap_detected:
        alper_gap_reason = (
            f"Detected {', '.join(sorted(alper_triggers))}: vendor buttons alone cannot unlock "
            "Prompt Caching or escape the >200K 2x cliff without Alper glue M* (run `rulegen interpolate`)."
        )
    else:
        alper_gap_reason = "No blocking cache-prefix or >200K cliff deadlock detected; standard cartridge morphisms suffice."

    cert_path_str: str | None = None
    cert_sha: str | None = None
    audit_dict: dict[str, Any] | None = None

    if emit_cert_dir is not None and top_chain is not None:
        out_dir = Path(emit_cert_dir).expanduser().resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        chain_rules = [cartridge.rules_by_id[mid] for mid in top_chain.morph_ids if mid in cartridge.rules_by_id]
        lean_src = emit_certificate(
            chain_rules,
            top_chain,
            title=f"RuleGen Scan Certificate: {Path(target).name}",
            lean_dir=lean_dir,
        )
        cert_file = out_dir / "certificate.lean"
        cert_file.write_text(lean_src, encoding="utf-8")
        cert_path_str = str(cert_file)
        cert_sha = hashlib.sha256(cert_file.read_bytes()).hexdigest()
        audit_res = audit_certificate(cert_file, lean_dir=lean_dir)
        audit_dict = audit_res.to_dict()

    base_usd = top_chain.baseline_monthly_usd if top_chain else 0.0
    opt_usd = top_chain.optimized_monthly_usd if top_chain else 0.0
    saved_usd = top_chain.monthly_savings_usd if top_chain else 0.0
    sav_pct = top_chain.savings_pct if top_chain else 0.0

    hash_payload = json.dumps(
        {
            "target": str(Path(target).resolve()),
            "cartridge_id": cartridge.manifest.id,
            "findings": [f.to_dict() for f in findings],
            "top_chain": top_chain.to_dict() if top_chain else None,
        },
        sort_keys=True,
    )
    scan_hash = hashlib.sha256(hash_payload.encode("utf-8")).hexdigest()

    report = ScanReport(
        target=str(Path(target).resolve()),
        cartridge_id=cartridge.manifest.id,
        cartridge_version=cartridge.manifest.version,
        author_id=cartridge.manifest.author_id,
        workload=workload.to_dict(),
        findings=findings,
        billing_csv_summary=csv_summary,
        optimal_chains=chains,
        top_chain=top_chain,
        baseline_monthly_usd=base_usd,
        optimized_monthly_usd=opt_usd,
        monthly_savings_usd=saved_usd,
        savings_pct=sav_pct,
        alper_gap_detected=alper_gap_detected,
        alper_gap_reason=alper_gap_reason,
        certificate_path=cert_path_str,
        certificate_sha256=cert_sha,
        lean_audit=audit_dict,
        scan_hash=scan_hash,
    )

    if json_out is not None:
        jpath = Path(json_out).expanduser().resolve()
        jpath.parent.mkdir(parents=True, exist_ok=True)
        jpath.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")

    return report
