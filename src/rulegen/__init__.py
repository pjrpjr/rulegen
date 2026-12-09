"""RuleGen: Zero-gate Lean 4 FinOps compiler for ToS-compliant cloud egress & LLM cost morphisms."""

from .schema import (
    CartridgeManifest,
    ChainSpec,
    CostSpec,
    DomainState,
    DynamicSpec,
    InterpolationResult,
    InvariantSpec,
    LeanAuditResult,
    MorphRule,
    ScanFinding,
    ScanReport,
    SchemaValidationError,
    SourceAttestation,
    WorkloadProfile,
    residency_compatible,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "CartridgeManifest",
    "ChainSpec",
    "CostSpec",
    "DomainState",
    "DynamicSpec",
    "InterpolationResult",
    "InvariantSpec",
    "LeanAuditResult",
    "MorphRule",
    "ScanFinding",
    "ScanReport",
    "SchemaValidationError",
    "SourceAttestation",
    "WorkloadProfile",
    "residency_compatible",
]
