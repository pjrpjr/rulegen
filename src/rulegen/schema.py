"""Strict typed dataclasses and validators for RuleGen .morph cartridges and reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import math
import re
from typing import Any
from urllib.parse import urlparse

MICROUSD_PER_USD = 1_000_000

ALLOWED_RESIDENCIES = ("US", "EU", "APAC", "GLOBAL")
ALLOWED_SEMANTIC_CLASSES = (
    "EXACT_BITWISE",
    "EQUIVALENT_MODEL_EXACT",
    "EQUIVALENT_CACHE_PREFIX",
    "EQUIVALENT_ASYNC_BATCH",
    "EQUIVALENT_CHUNKED_REDUCE",
)
ALLOWED_ARTERIES = ("cloud_egress", "ai_inference", "cross_artery_glue")
ALLOWED_COST_UNITS = (
    "per_gb",
    "per_1m_input_tokens",
    "per_1m_output_tokens",
    "per_request",
    "flat_monthly",
)
ALLOWED_CACHE_STATES = ("cold", "warm_5m", "warm_1h", "na")
ALLOWED_BATCH_MODES = ("sync", "async_24h", "na")
ALLOWED_CONTEXT_TIERS = ("le_200k", "gt_200k", "any")

_SNAKE_ID_RE = re.compile(r"^[a-z][a-z0-9_]*$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class SchemaValidationError(ValueError):
    """Raised when a .morph rule, manifest, or report fails strict schema validation."""

    def __init__(self, errors: list[str] | str) -> None:
        if isinstance(errors, str):
            errors = [errors]
        self.errors = errors
        super().__init__("; ".join(errors))


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def residency_compatible(req: str, actual: str) -> bool:
    """Return True iff actual residency satisfies required residency policy."""
    if req not in ALLOWED_RESIDENCIES or actual not in ALLOWED_RESIDENCIES:
        return False
    return req == actual or req == "GLOBAL"


def validate_sha256_hex(value: Any, field_name: str = "snapshot_sha256") -> str:
    """Validate a strict 64-character lowercase hex SHA-256 digest."""
    if not isinstance(value, str) or not _SHA256_HEX_RE.match(value):
        raise SchemaValidationError(
            f"{field_name} must be a 64-character lowercase hex SHA-256 string, got {value!r}"
        )
    return value


def validate_https_url(value: Any, field_name: str = "official_url") -> str:
    """Validate an HTTPS official documentation URL."""
    if not isinstance(value, str) or not value.startswith("https://"):
        raise SchemaValidationError(f"{field_name} must start with 'https://', got {value!r}")
    parsed = urlparse(value)
    if not parsed.netloc or "." not in parsed.netloc:
        raise SchemaValidationError(f"{field_name} must contain a valid hostname, got {value!r}")
    return value


@dataclass(frozen=True)
class DomainState:
    provider: str
    transport: str
    residency: str
    cache_state: str = "na"
    batch_mode: str = "na"
    context_tier: str = "any"

    def __post_init__(self) -> None:
        errors: list[str] = []
        if not isinstance(self.provider, str) or not self.provider.strip():
            errors.append("domain.provider must be a non-empty string")
        if not isinstance(self.transport, str) or not self.transport.strip():
            errors.append("domain.transport must be a non-empty string")
        if self.residency not in ALLOWED_RESIDENCIES:
            errors.append(
                f"domain.residency must be one of {ALLOWED_RESIDENCIES}, got {self.residency!r}"
            )
        if self.cache_state not in ALLOWED_CACHE_STATES:
            errors.append(
                f"domain.cache_state must be one of {ALLOWED_CACHE_STATES}, got {self.cache_state!r}"
            )
        if self.batch_mode not in ALLOWED_BATCH_MODES:
            errors.append(
                f"domain.batch_mode must be one of {ALLOWED_BATCH_MODES}, got {self.batch_mode!r}"
            )
        if self.context_tier not in ALLOWED_CONTEXT_TIERS:
            errors.append(
                f"domain.context_tier must be one of {ALLOWED_CONTEXT_TIERS}, got {self.context_tier!r}"
            )
        if errors:
            raise SchemaValidationError(errors)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "DomainState":
        if not isinstance(data, dict):
            raise SchemaValidationError(f"domain must be a mapping, got {type(data).__name__}")
        return cls(
            provider=str(data.get("provider", "")).strip(),
            transport=str(data.get("transport", "")).strip(),
            residency=str(data.get("residency", "")).strip(),
            cache_state=str(data.get("cache_state", "na")).strip(),
            batch_mode=str(data.get("batch_mode", "na")).strip(),
            context_tier=str(data.get("context_tier", "any")).strip(),
        )


@dataclass(frozen=True)
class CostSpec:
    unit: str
    baseline_microusd: int
    optimized_microusd: int
    multiplier_num: int = 1
    multiplier_den: int = 1
    formula_human: str = ""

    def __post_init__(self) -> None:
        errors: list[str] = []
        if self.unit not in ALLOWED_COST_UNITS:
            errors.append(f"cost.unit must be one of {ALLOWED_COST_UNITS}, got {self.unit!r}")
        if not _is_strict_int(self.baseline_microusd) or self.baseline_microusd < 0:
            errors.append(
                f"cost.baseline_microusd must be a non-negative int, got {self.baseline_microusd!r}"
            )
        if not _is_strict_int(self.optimized_microusd) or self.optimized_microusd < 0:
            errors.append(
                f"cost.optimized_microusd must be a non-negative int, got {self.optimized_microusd!r}"
            )
        if (
            _is_strict_int(self.baseline_microusd)
            and _is_strict_int(self.optimized_microusd)
            and self.optimized_microusd > self.baseline_microusd
        ):
            errors.append(
                f"cost.optimized_microusd ({self.optimized_microusd}) must be <= "
                f"cost.baseline_microusd ({self.baseline_microusd})"
            )
        if not _is_strict_int(self.multiplier_num) or self.multiplier_num < 0:
            errors.append(
                f"cost.multiplier_num must be a non-negative int, got {self.multiplier_num!r}"
            )
        if not _is_strict_int(self.multiplier_den) or self.multiplier_den <= 0:
            errors.append(
                f"cost.multiplier_den must be a positive int, got {self.multiplier_den!r}"
            )
        if (
            _is_strict_int(self.multiplier_num)
            and _is_strict_int(self.multiplier_den)
            and self.multiplier_den > 0
            and self.multiplier_num > self.multiplier_den
        ):
            errors.append(
                f"cost multiplier {self.multiplier_num}/{self.multiplier_den} exceeds 1 (non-increasing violation)"
            )
        if errors:
            raise SchemaValidationError(errors)

    @property
    def savings_microusd(self) -> int:
        return self.baseline_microusd - self.optimized_microusd

    @property
    def savings_pct(self) -> float:
        if self.baseline_microusd == 0:
            return 0.0
        return round(self.savings_microusd * 100.0 / self.baseline_microusd, 2)

    def apply_microusd(self, cost_microusd: int) -> int:
        """Apply exact integer rational cost transform floor(c * num / den), guaranteed <= c."""
        if cost_microusd < 0:
            raise ValueError("cost_microusd must be non-negative")
        return (cost_microusd * self.multiplier_num) // self.multiplier_den

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CostSpec":
        if not isinstance(data, dict):
            raise SchemaValidationError(f"cost must be a mapping, got {type(data).__name__}")
        base = data.get("baseline_microusd")
        opt = data.get("optimized_microusd")
        num = data.get("multiplier_num")
        den = data.get("multiplier_den")
        if num is None or den is None:
            if _is_strict_int(base) and _is_strict_int(opt) and base > 0:
                g = math.gcd(opt, base)
                num = opt // g
                den = base // g
            else:
                num = 0 if opt == 0 else 1
                den = 1
        return cls(
            unit=str(data.get("unit", "")).strip(),
            baseline_microusd=base,  # type: ignore[arg-type]
            optimized_microusd=opt,  # type: ignore[arg-type]
            multiplier_num=num,  # type: ignore[arg-type]
            multiplier_den=den,  # type: ignore[arg-type]
            formula_human=str(data.get("formula_human", "")).strip(),
        )


@dataclass(frozen=True)
class InvariantSpec:
    latency_delta_ms: int
    max_added_latency_ms: int
    residency_preserved: bool
    semantic_class: str
    tos_compliant: bool
    tos_justification: str

    def __post_init__(self) -> None:
        errors: list[str] = []
        if not _is_strict_int(self.latency_delta_ms):
            errors.append(
                f"invariants.latency_delta_ms must be an int, got {self.latency_delta_ms!r}"
            )
        if not _is_strict_int(self.max_added_latency_ms) or self.max_added_latency_ms < 0:
            errors.append(
                f"invariants.max_added_latency_ms must be a non-negative int, got {self.max_added_latency_ms!r}"
            )
        if not isinstance(self.residency_preserved, bool):
            errors.append("invariants.residency_preserved must be a bool")
        if self.semantic_class not in ALLOWED_SEMANTIC_CLASSES:
            errors.append(
                f"invariants.semantic_class must be one of {ALLOWED_SEMANTIC_CLASSES}, "
                f"got {self.semantic_class!r}"
            )
        if self.tos_compliant is not True:
            errors.append(
                f"invariants.tos_compliant MUST be strictly True (hard ToS gate), got {self.tos_compliant!r}"
            )
        if not isinstance(self.tos_justification, str) or not self.tos_justification.strip():
            errors.append("invariants.tos_justification must be a non-empty explanation")
        if errors:
            raise SchemaValidationError(errors)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "InvariantSpec":
        if not isinstance(data, dict):
            raise SchemaValidationError(f"invariants must be a mapping, got {type(data).__name__}")
        return cls(
            latency_delta_ms=data.get("latency_delta_ms", 0),  # type: ignore[arg-type]
            max_added_latency_ms=data.get("max_added_latency_ms", 0),  # type: ignore[arg-type]
            residency_preserved=data.get("residency_preserved"),  # type: ignore[arg-type]
            semantic_class=str(data.get("semantic_class", "")).strip(),
            tos_compliant=data.get("tos_compliant"),  # type: ignore[arg-type]
            tos_justification=str(data.get("tos_justification", "")).strip(),
        )


@dataclass(frozen=True)
class SourceAttestation:
    official_url: str
    snapshot_file: str
    snapshot_sha256: str
    fetched_at: str
    excerpt: str = ""

    def __post_init__(self) -> None:
        errors: list[str] = []
        try:
            validate_https_url(self.official_url, "source.official_url")
        except SchemaValidationError as exc:
            errors.extend(exc.errors)
        if not isinstance(self.snapshot_file, str) or not self.snapshot_file.strip():
            errors.append("source.snapshot_file must be a non-empty relative path")
        try:
            validate_sha256_hex(self.snapshot_sha256, "source.snapshot_sha256")
        except SchemaValidationError as exc:
            errors.extend(exc.errors)
        if not isinstance(self.fetched_at, str) or not self.fetched_at.strip():
            errors.append("source.fetched_at must be a non-empty date string")
        if errors:
            raise SchemaValidationError(errors)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SourceAttestation":
        if not isinstance(data, dict):
            raise SchemaValidationError(f"source must be a mapping, got {type(data).__name__}")
        return cls(
            official_url=str(data.get("official_url", "")).strip(),
            snapshot_file=str(data.get("snapshot_file", "")).strip(),
            snapshot_sha256=str(data.get("snapshot_sha256", "")).strip(),
            fetched_at=str(data.get("fetched_at", "")).strip(),
            excerpt=str(data.get("excerpt", "")).strip(),
        )


@dataclass(frozen=True)
class DynamicSpec:
    is_dynamic: bool = False
    ttl_seconds: int = 0
    cache_write_overhead_pct: int = 0
    cache_read_discount_pct: int = 0
    min_reuse_hits: int = 1

    def __post_init__(self) -> None:
        errors: list[str] = []
        if not isinstance(self.is_dynamic, bool):
            errors.append("dynamic.is_dynamic must be a bool")
        if not _is_strict_int(self.ttl_seconds) or self.ttl_seconds < 0:
            errors.append("dynamic.ttl_seconds must be a non-negative int")
        if not _is_strict_int(self.cache_write_overhead_pct) or self.cache_write_overhead_pct < 0:
            errors.append("dynamic.cache_write_overhead_pct must be a non-negative int")
        if (
            not _is_strict_int(self.cache_read_discount_pct)
            or not 0 <= self.cache_read_discount_pct <= 100
        ):
            errors.append("dynamic.cache_read_discount_pct must be an int in [0, 100]")
        if not _is_strict_int(self.min_reuse_hits) or self.min_reuse_hits < 1:
            errors.append("dynamic.min_reuse_hits must be an int >= 1")
        if errors:
            raise SchemaValidationError(errors)

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "DynamicSpec":
        if not data:
            return cls()
        if not isinstance(data, dict):
            raise SchemaValidationError(f"dynamic must be a mapping, got {type(data).__name__}")
        return cls(
            is_dynamic=bool(data.get("is_dynamic", False)),
            ttl_seconds=data.get("ttl_seconds", 0),  # type: ignore[arg-type]
            cache_write_overhead_pct=data.get("cache_write_overhead_pct", 0),  # type: ignore[arg-type]
            cache_read_discount_pct=data.get("cache_read_discount_pct", 0),  # type: ignore[arg-type]
            min_reuse_hits=data.get("min_reuse_hits", 1),  # type: ignore[arg-type]
        )


@dataclass(frozen=True)
class MorphRule:
    id: str
    name: str
    artery: str
    vendor: str
    version: str
    author_id: str
    domain_in: DomainState
    domain_out: DomainState
    cost: CostSpec
    invariants: InvariantSpec
    source: SourceAttestation
    dynamic: DynamicSpec = field(default_factory=DynamicSpec)

    def __post_init__(self) -> None:
        errors: list[str] = []
        if not isinstance(self.id, str) or not _SNAKE_ID_RE.match(self.id):
            errors.append(f"id must be snake_case matching ^[a-z][a-z0-9_]*$, got {self.id!r}")
        if not isinstance(self.name, str) or not self.name.strip():
            errors.append("name must be a non-empty string")
        if self.artery not in ALLOWED_ARTERIES:
            errors.append(f"artery must be one of {ALLOWED_ARTERIES}, got {self.artery!r}")
        if not isinstance(self.vendor, str) or not self.vendor.strip():
            errors.append("vendor must be a non-empty string")
        if not isinstance(self.version, str) or not self.version.strip():
            errors.append("version must be a non-empty string")
        if not isinstance(self.author_id, str) or not self.author_id.strip():
            errors.append("author_id must be a non-empty string")
        if self.invariants.residency_preserved and not residency_compatible(
            self.domain_in.residency, self.domain_out.residency
        ):
            errors.append(
                f"residency mismatch: domain_in ({self.domain_in.residency}) is not compatible "
                f"with domain_out ({self.domain_out.residency}) when residency_preserved=True"
            )
        if errors:
            raise SchemaValidationError(errors)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "MorphRule":
        if not isinstance(data, dict):
            raise SchemaValidationError(f"morph YAML root must be a mapping, got {type(data).__name__}")
        return cls(
            id=str(data.get("id", "")).strip(),
            name=str(data.get("name", "")).strip(),
            artery=str(data.get("artery", "")).strip(),
            vendor=str(data.get("vendor", "")).strip(),
            version=str(data.get("version", "")).strip(),
            author_id=str(data.get("author_id", "")).strip(),
            domain_in=DomainState.from_dict(data.get("domain_in", {})),
            domain_out=DomainState.from_dict(data.get("domain_out", {})),
            cost=CostSpec.from_dict(data.get("cost", {})),
            invariants=InvariantSpec.from_dict(data.get("invariants", {})),
            source=SourceAttestation.from_dict(data.get("source", {})),
            dynamic=DynamicSpec.from_dict(data.get("dynamic")),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class CartridgeManifest:
    id: str
    name: str
    version: str
    author_id: str
    description: str = ""
    morphs: list[str] = field(default_factory=list)
    license: str = "Apache-2.0"
    protocol_fee_bps: int = 3000
    author_fee_bps: int = 7000

    def __post_init__(self) -> None:
        errors: list[str] = []
        if not isinstance(self.id, str) or not self.id.strip():
            errors.append("manifest.id must be a non-empty string")
        if not isinstance(self.name, str) or not self.name.strip():
            errors.append("manifest.name must be a non-empty string")
        if not isinstance(self.version, str) or not self.version.strip():
            errors.append("manifest.version must be a non-empty string")
        if not isinstance(self.author_id, str) or not self.author_id.strip():
            errors.append("manifest.author_id must be a non-empty string")
        if self.protocol_fee_bps + self.author_fee_bps != 10_000:
            errors.append(
                f"manifest fee split must sum to 10000 bps, got {self.protocol_fee_bps} + {self.author_fee_bps}"
            )
        if errors:
            raise SchemaValidationError(errors)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CartridgeManifest":
        if not isinstance(data, dict):
            raise SchemaValidationError(f"manifest.yaml must be a mapping, got {type(data).__name__}")
        raw_morphs = data.get("morphs", [])
        morph_ids: list[str] = []
        if isinstance(raw_morphs, list):
            for item in raw_morphs:
                if isinstance(item, str):
                    morph_ids.append(item.strip())
                elif isinstance(item, dict) and "id" in item:
                    morph_ids.append(str(item["id"]).strip())
        cid = str(data.get("id") or data.get("cartridge_id") or "").strip()
        return cls(
            id=cid,
            name=str(data.get("name") or cid).strip(),
            version=str(data.get("version", "1.0.0")).strip(),
            author_id=str(data.get("author_id", "rulegen-core")).strip(),
            description=str(data.get("description", "")).strip(),
            morphs=morph_ids,
            license=str(data.get("license", "Apache-2.0")).strip(),
            protocol_fee_bps=int(data.get("protocol_fee_bps", 3000)),
            author_fee_bps=int(data.get("author_fee_bps", 7000)),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class WorkloadProfile:
    name: str = "growth"
    residency: str = "US"
    monthly_egress_gb: int = 50_000
    monthly_nat_gb: int = 20_000
    monthly_cross_az_gb: int = 30_000
    monthly_input_mtokens: int = 600
    monthly_output_mtokens: int = 120
    cacheable_prefix_ratio: float = 0.85
    batch_eligible_ratio: float = 0.60
    long_context_gt_200k: bool = False
    egress_provider: str = "aws"
    inference_provider: str = "anthropic"

    def __post_init__(self) -> None:
        if self.residency not in ALLOWED_RESIDENCIES:
            raise SchemaValidationError(f"workload.residency invalid: {self.residency!r}")
        if not 0.0 <= self.cacheable_prefix_ratio <= 1.0:
            raise SchemaValidationError("workload.cacheable_prefix_ratio must be in [0.0, 1.0]")
        if not 0.0 <= self.batch_eligible_ratio <= 1.0:
            raise SchemaValidationError("workload.batch_eligible_ratio must be in [0.0, 1.0]")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_preset(cls, preset: str) -> "WorkloadProfile":
        presets = {
            "startup": cls(
                name="startup",
                residency="US",
                monthly_egress_gb=10_000,
                monthly_nat_gb=5_000,
                monthly_cross_az_gb=8_000,
                monthly_input_mtokens=150,
                monthly_output_mtokens=30,
                cacheable_prefix_ratio=0.80,
                batch_eligible_ratio=0.50,
            ),
            "growth": cls(
                name="growth",
                residency="US",
                monthly_egress_gb=50_000,
                monthly_nat_gb=25_000,
                monthly_cross_az_gb=40_000,
                monthly_input_mtokens=800,
                monthly_output_mtokens=160,
                cacheable_prefix_ratio=0.85,
                batch_eligible_ratio=0.60,
            ),
            "enterprise": cls(
                name="enterprise",
                residency="US",
                monthly_egress_gb=250_000,
                monthly_nat_gb=120_000,
                monthly_cross_az_gb=180_000,
                monthly_input_mtokens=4_000,
                monthly_output_mtokens=800,
                cacheable_prefix_ratio=0.88,
                batch_eligible_ratio=0.65,
            ),
        }
        if preset not in presets:
            raise SchemaValidationError(
                f"Unknown workload preset {preset!r}; expected one of {tuple(presets)}"
            )
        return presets[preset]


@dataclass(frozen=True)
class ChainSpec:
    id: str
    name: str
    description: str
    morph_ids: list[str]
    artery_a_morph_ids: list[str]
    artery_b_morph_ids: list[str]
    glue_morph_ids: list[str]
    residency: str
    baseline_monthly_microusd: int
    optimized_monthly_microusd: int
    savings_pct: float
    max_added_latency_ms: int
    semantic_classes: list[str]
    tos_compliant: bool = True

    def __post_init__(self) -> None:
        if self.tos_compliant is not True:
            raise SchemaValidationError("ChainSpec.tos_compliant must be True")
        if self.optimized_monthly_microusd > self.baseline_monthly_microusd:
            raise SchemaValidationError(
                f"ChainSpec optimized ({self.optimized_monthly_microusd}) > "
                f"baseline ({self.baseline_monthly_microusd})"
            )

    @property
    def baseline_monthly_usd(self) -> float:
        return round(self.baseline_monthly_microusd / MICROUSD_PER_USD, 2)

    @property
    def optimized_monthly_usd(self) -> float:
        return round(self.optimized_monthly_microusd / MICROUSD_PER_USD, 2)

    @property
    def monthly_savings_usd(self) -> float:
        return round(
            (self.baseline_monthly_microusd - self.optimized_monthly_microusd) / MICROUSD_PER_USD,
            2,
        )

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["baseline_monthly_usd"] = self.baseline_monthly_usd
        d["optimized_monthly_usd"] = self.optimized_monthly_usd
        d["monthly_savings_usd"] = self.monthly_savings_usd
        return d


@dataclass(frozen=True)
class LeanAuditResult:
    passed: bool
    lean_file: str
    command: list[str]
    returncode: int
    declarations: list[str]
    axioms_by_decl: dict[str, list[str]]
    forbidden_tokens_found: list[str]
    disallowed_axioms: dict[str, list[str]]
    missing_declarations: list[str]
    stdout: str
    stderr: str
    elapsed_seconds: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ScanFinding:
    file: str
    line: int
    pattern_id: str
    artery: str
    vendor: str
    severity: str
    snippet: str
    recommended_morphs: list[str]
    message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ScanReport:
    target: str
    cartridge_id: str
    cartridge_version: str
    author_id: str
    workload: dict[str, Any]
    findings: list[ScanFinding]
    billing_csv_summary: dict[str, Any] | None
    optimal_chains: list[ChainSpec]
    top_chain: ChainSpec | None
    baseline_monthly_usd: float
    optimized_monthly_usd: float
    monthly_savings_usd: float
    savings_pct: float
    alper_gap_detected: bool
    alper_gap_reason: str
    certificate_path: str | None
    certificate_sha256: str | None
    lean_audit: dict[str, Any] | None
    scan_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "cartridge_id": self.cartridge_id,
            "cartridge_version": self.cartridge_version,
            "author_id": self.author_id,
            "workload": self.workload,
            "findings": [f.to_dict() for f in self.findings],
            "billing_csv_summary": self.billing_csv_summary,
            "optimal_chains": [c.to_dict() for c in self.optimal_chains],
            "top_chain": self.top_chain.to_dict() if self.top_chain else None,
            "baseline_monthly_usd": self.baseline_monthly_usd,
            "optimized_monthly_usd": self.optimized_monthly_usd,
            "monthly_savings_usd": self.monthly_savings_usd,
            "savings_pct": self.savings_pct,
            "alper_gap_detected": self.alper_gap_detected,
            "alper_gap_reason": self.alper_gap_reason,
            "certificate_path": self.certificate_path,
            "certificate_sha256": self.certificate_sha256,
            "lean_audit": self.lean_audit,
            "scan_hash": self.scan_hash,
        }


@dataclass(frozen=True)
class InterpolationResult:
    scenario: str
    blocked_reason: str
    failed_probe_lean: str
    failed_probe_error: str
    missing_morphism_signature: str
    missing_morphism_rule: dict[str, Any]
    glue_files: list[str]
    payload_verification: dict[str, Any]
    healed_certificate_lean: str
    healed_audit: dict[str, Any]
    baseline_monthly_microusd: int
    optimized_monthly_microusd: int
    savings_pct: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
