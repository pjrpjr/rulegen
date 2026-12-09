# RuleGen Architecture & Shared Interface Contract

All Swarm workers build against this exact contract in `/Users/a1-6/Documents/rulegen`.
**Strict directory ownership** prevents file collisions across parallel workers.

## 1. Cost Unit & Invariant Conventions
- **Monetary unit**: `microusd` (`Nat`, `$1 = 1_000_000 microusd`, so `$0.045/GB = 45_000 microusd/GB`, `$3.00/1M tokens = 3_000_000 microusd/1M tokens`, `$0.30/1M tokens = 300_000 microusd/1M tokens`).
  - Integer `Nat` micro-dollars guarantee exact arithmetic in Lean 4 (`omega`/`decide`) with ZERO floating-point rounding drift.
- **Residency Regions** (`Residency`): `US`, `EU`, `APAC`, `GLOBAL`.
  - Policy rule: `residencyCompatible (req : Residency) (actual : Residency) : Bool`:
    - `GLOBAL` allows any region; `US` requires `US`; `EU` requires `EU`; `APAC` requires `APAC`.
    - Equivalently `req == actual || req == Residency.GLOBAL`.
- **Semantic Equivalence** (`SemanticClass`): `EXACT_BITWISE`, `EQUIVALENT_MODEL_EXACT`, `EQUIVALENT_CACHE_PREFIX`, `EQUIVALENT_ASYNC_BATCH`, `EQUIVALENT_CHUNKED_REDUCE`.
  - Ordering/compatibility preserves core task semantics without model-quality downgrade!
- **ToS Compliance**: `tosCompliant : Bool` MUST be `true` (enforced by type-level proof `h_tos : tosCompliant = true` in Lean 4!).
  - ZERO ToS violations, ZERO multi-account abuse, ZERO scraping/unauthenticated hacks — 100% vendor-documented official pricing tiers, VPC endpoints, Bandwidth Alliance, Prompt Caching, and Batch APIs.

## 2. Canonical `.morph.yaml` Schema (`cartridges/ai-cloud-arteries/morphs/*.morph.yaml`)
Every `.morph.yaml` file in `cartridges/ai-cloud-arteries/morphs/` MUST contain:
```yaml
id: aws_nat_to_s3_gateway_endpoint          # snake_case unique identifier
name: "AWS NAT Gateway -> S3 VPC Gateway Endpoint"
artery: cloud_egress                        # cloud_egress | ai_inference | cross_artery_glue
vendor: AWS
version: "1.0.0"
author_id: "rulegen-core"                   # cartridge author id for bilateral revenue split
domain_in:
  provider: "aws"
  transport: "nat_gateway_public"           # e.g., nat_gateway_public, s3_internet_egress, cross_az, sync_uncached_api, long_context_over_200k
  residency: "US"                           # US | EU | APAC | GLOBAL
  cache_state: "cold"                       # cold | warm_5m | warm_1h | na
  batch_mode: "sync"                        # sync | async_24h | na
  context_tier: "any"                       # le_200k | gt_200k | any
domain_out:
  provider: "aws"
  transport: "s3_gateway_vpc_endpoint"
  residency: "US"
  cache_state: "cold"
  batch_mode: "sync"
  context_tier: "any"
cost:
  unit: "per_gb"                            # per_gb | per_1m_input_tokens | per_1m_output_tokens | per_request | flat_monthly
  baseline_microusd: 45000                  # $0.045/GB
  optimized_microusd: 0                     # $0.000/GB
  multiplier_num: 0                         # optional exact rational factor optimized/baseline (num/den)
  multiplier_den: 1
  formula_human: "AWS NAT Gateway data processing ($0.045/GB) -> S3 Gateway VPC Endpoint ($0.00/GB)"
invariants:
  latency_delta_ms: -2                      # negative = faster, positive = added ms; max_added_ms >= 0 used in Lean Nat bound
  max_added_latency_ms: 0                   # Nat upper bound on added latency (ms)
  residency_preserved: true
  semantic_class: "EXACT_BITWISE"
  tos_compliant: true
  tos_justification: "Official AWS VPC Gateway Endpoint for S3 documented at zero data processing fee."
source:
  official_url: "https://aws.amazon.com/vpc/pricing/"
  snapshot_file: "snapshots/aws_nat_to_s3_gateway_endpoint.txt"
  snapshot_sha256: "<64-hex-sha256-of-snapshot-file-bytes>"
  fetched_at: "2026-12-09"
  excerpt: "Short exact quote from official pricing page"
dynamic:                                    # optional, for Dyn.lean stateful morphisms (e.g. Prompt Cache TTL)
  is_dynamic: false
  ttl_seconds: 0
  cache_write_overhead_pct: 0
  cache_read_discount_pct: 0
  min_reuse_hits: 1
```

## 3. Lean 4 Kernel Contract (`lean/RuleGen/...`)
- Pure Lean 4 (compatible with Lean 4.36.0 AND Lean 4.x stable in Daytona, **ZERO Mathlib dependency**).
- `lean/lakefile.lean`: package `rulegen`, `lean_lib RuleGen`.
- Modules:
  - `RuleGen.Static`: `StaticFamily`, `ofFamily`, `ofMap`, `ofMap_id`, `ofMap_comp`, `ofMap_eq`, `product`, `product_fiber`, `copy`, `discard`, `associator`, `braiding` (derived from `FormalGen/lean/Static.lean`).
  - `RuleGen.Dyn`: `DynObj`, `DynMor`, `DynMor.id`, `DynMor.comp`, `DynMor.tensor`, `DynMor.tensor_id`, `DynMor.interchange`, `DynMor.sim`, `dynamic_identity`, `dynamic_associative` (derived from `FormalGen/lean/Dyn.lean` for discrete stateful billing / cache-TTL evolution!).
  - `RuleGen.CostAlgebra`: `Residency`, `SemanticClass`, `WorkloadState`, `CostBound`, `InvariantSpec`, `SourceAttestation`, `RuleObj`, `RuleMor`, `RuleMor.id`, `RuleMor.comp`, `RuleMor.tensor`, `RuleMor.comp_assoc`, `RuleMor.tensor_interchange`, `RuleMor.savings_guarantee`, `RuleMor.chain_preserves_all_invariants`, `MissingMorphismGap` (formal gap type for Alper interpolation!).
  - `RuleGen.lean`: root re-export + self-test theorems + strict `#print axioms` verification compatibility.
- **ZERO `sorry`, ZERO `sorryAx`, ZERO `admit`, ZERO custom `axiom`, ZERO `native_decide`**. Allowed axioms strictly `⊆ {propext, Classical.choice, Quot.sound}` (ideally empty or `{propext}` only!).

## 4. Python Package Layout (`src/rulegen/`)
- `pyproject.toml`: package `rulegen`, entry point `rulegen = "rulegen.cli:main"`, pure stdlib + `pyyaml` (minimal deps so `uvx` runs in <5s!).
- `src/rulegen/schema.py`: dataclasses & strict validator for `.morph.yaml`, `CartridgeManifest`, `ChainSpec`, `ScanReport`.
- `src/rulegen/lean_emit.py`: compiles `.morph.yaml` rules and 3–5 step chains into standalone Lean 4 `certificate.lean`, runs `lake env lean`, executes FormalGen-style `#print axioms` strict kernel audit (asserts exit 0, all exports audited, zero `sorryAx`, axioms `⊆ {propext, Classical.choice, Quot.sound}`).
- `src/rulegen/cartridge.py`: loads cartridges, verifies snapshot SHA-256 integrity, builds compositional graph, searches cost-optimal 3–5 step legal chains (combinatorial scaling + monotone cost pruning), exports `validate_cartridge(...)`.
- `src/rulegen/interpolator.py`: **Alper Missing-Morphism Interpolator (`taste-100x` Core 2)**: inspects a real Lean 4 unmet-domain/cliff obligation (e.g. `>200K` token 2× cliff + unaligned cache prefix + cross-cloud egress), derives exact missing type signature `M* : StateA ⟶ StateB`, synthesizes `<100`-line stdlib Python glue code into `glue/`, tests it on real payloads, and compiles + audits the healed Lean 4 `certificate.lean` (zero `sorryAx`!).
- `src/rulegen/scanner.py`: scans real code repositories (Python/TS/JS/Terraform/YAML/Docker/Helm) AND billing CSVs to detect live AWS/GCP/Azure egress cliffs and OpenAI/Anthropic/Gemini/Bedrock LLM cliffs with exact `file:line` citations, computes monthly baseline vs optimized USD cost using loaded `.morph` rules, selects optimal chain + missing-morphism glue gap, and optionally emits audited `certificate.lean`.
- `src/rulegen/cli.py`: zero-gate CLI (`rulegen scan`, `rulegen verify`, `rulegen validate-cartridge`, `rulegen interpolate`, `rulegen certify`).

## 5. Cloudflare Worker + Creem Parallel Issuance Gateway (`gateway/`)
- TypeScript Cloudflare Worker (`gateway/wrangler.toml`, `gateway/src/index.ts`, `gateway/src/creem.ts`, `gateway/src/crypto.ts`, `gateway/src/ledger.ts`, `gateway/schema.sql`, `gateway/test/worker.test.ts`).
- Endpoints:
  - `GET /health`
  - `POST /v1/checkout` (Creem checkout creation w/ cartridge author split metadata; zero hardcoded keys)
  - `POST /v1/webhooks/creem` (HMAC-SHA256 signature verification, idempotent `checkout.completed` handling, cryptographic certificate issuance, 70%/30% bilateral cartridge author/protocol revenue-split double-entry ledger write)
  - `GET /v1/certificates/:id` (self-serve retrieval & signature verification)
  - `GET /v1/ledger/splits` (bilateral royalty balances per `author_id` + protocol anchor)
  - `POST /v1/cartridges/verify-manifest` (stateless cartridge attestation & SHA-256 verification)
- Tested end-to-end with real HMAC-SHA256 crypto, real webhook replay idempotency, real SQLite/D1 double-entry ledger, and real HTTP worker runtime tests.
