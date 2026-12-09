# RuleGen

[![Verify .morph Cartridges & Lean 4 Kernel](https://github.com/pjrpjr/rulegen/actions/workflows/verify-cartridge.yml/badge.svg)](https://github.com/pjrpjr/rulegen/actions/workflows/verify-cartridge.yml) [![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**Pure Lean 4 FinOps compiler, missing-morphism glue synthesizer, and bilateral `.morph` cartridge protocol for ToS-compliant cloud egress & LLM cost optimization.**

- **Live Edge Portal & Bilateral Issuance Gateway (Cloudflare Workers + D1)**: [`https://rulegen.fastmesh.dev`](https://rulegen.fastmesh.dev) · [`/v1/cartridges`](https://rulegen.fastmesh.dev/v1/cartridges) · [`/v1/ledger/splits`](https://rulegen.fastmesh.dev/v1/ledger/splits)
- **Self-Serve Pro Audit Certificate & Glue Bundle (`$29` one-time, zero human loop)**: [`https://www.creem.io/product/prod_5R4OWZMZg3fD4bsy7A7hBW`](https://www.creem.io/product/prod_5R4OWZMZg3fD4bsy7A7hBW)

RuleGen extracts the categorical proof-reuse core of Apache 2.0 [`lamm-mit/FormalGen`](https://github.com/lamm-mit/FormalGen) (Marom & Buehler, 2026, `arXiv:2611.41809`) out of wet-lab materials science and compiles official vendor pricing/routing documentation into machine-checked Lean 4 certificates (`certificate.lean`, **zero `sorryAx`**, **zero Mathlib**) plus `<95`-line stdlib glue code when vendor switches alone deadlock.

Every rule in RuleGen is **100% vendor-documented and ToS-compliant** (VPC Gateway Endpoints, Bandwidth Alliance, Prompt Caching, Message Batches, Flex Processing, Private Google Access, Regional Co-location). Non-ToS-compliant paths are unrepresentable at the Lean type level (`h_tos : tosCompliant = true`).

---

## Quickstart (1 Command, Zero Install)

```bash
uvx --from git+https://github.com/pjrpjr/rulegen rulegen scan .
```

Running from a local checkout:

```bash
uvx --from . rulegen scan .
```

Scan a repo + anonymized billing CSV and emit an independently auditable Lean 4 certificate:

```bash
uv run rulegen scan /path/to/repo \
  --billing-csv billing.csv \
  --cartridge cartridges/ai-cloud-arteries \
  --lean-dir lean \
  --emit-cert ./out-cert \
  --json-out ./out-cert/scan_report.json

uv run rulegen verify ./out-cert/certificate.lean --lean-dir lean
```

---

## Verified Build Snapshot (`v0.1.0`)

| Component | Verified Metric | Source / Receipt |
| :--- | :--- | :--- |
| **Lean 4 Categorical Kernel** (`lean/`) | **74 theorems**, **170 declarations**, **0 `sorryAx`**, **0 Mathlib**, axioms `⊆ {propext, Classical.choice, Quot.sound}` (`95/170` axiom-free) | [`lean/RuleGen.lean`](lean/RuleGen.lean) |
| **Cloud Cross-Verification** (Daytona `x86_64`) | Ubuntu 24.04 Linux `x86_64`, Lean `4.36.0`, `lake build` in `4.60s`, `#print axioms` `170/170` in `0.67s`, `0` leaked sandboxes | [`launch/daytona_verification_receipt.json`](launch/daytona_verification_receipt.json) |
| **Cartridge #1 (`ai-cloud-arteries`)** | **45** official-doc `.morph.yaml` rules (`19` cloud egress, `24` AI inference incl. `15` dynamic TTL, `2` cross-artery glue), **45/45** SHA-256 verified across **21** live vendor docs | [`cartridges/ai-cloud-arteries/manifest.yaml`](cartridges/ai-cloud-arteries/manifest.yaml) |
| **Cross-Artery Chains** | **4** verified 4–5 step chains achieving **67.75%–91.38%** bill reduction (`AWS+Bedrock`, `AWS+R2+Anthropic`, `GCP+Vertex`, `Azure+R2+OpenAI`) | [`cartridges/ai-cloud-arteries/chains/verified_chains.yaml`](cartridges/ai-cloud-arteries/chains/verified_chains.yaml) |
| **Alper Missing-Morphism Glue** (`glue/`) | **2** stdlib-only proxies strictly `<95` lines: `context_cliff_prefix_proxy.py` (**90** lines), `zero_egress_cache_bridge.py` (**87** lines); live `430,403`-token test -> `3` lossless chunks (`<=177,844`), healed cert `38/38` decls (`0` `sorryAx`), `-88.01%` (`$6,900.00 -> $827.40/mo`) | [`glue/`](glue/) |
| **Local E2E Verification** | **6/6** checks green: `validate-cartridge` (`45/45` SHA-256, `150/150` Lean decls), `interpolate`, `uvx` zero-gate install, **19/19** `pytest`, `gateway` **0** `tsc` errors & **7/7** Vitest | [`launch/e2e_verification_receipt.json`](launch/e2e_verification_receipt.json) |
| **OSS Repo Benchmarks** | **5** high-star open-source AI repositories audited end-to-end with real `file:line` citations & zero-`sorryAx` `certificate.lean` proofs | [`benchmarks/oss-audits/REPORT.md`](benchmarks/oss-audits/REPORT.md) |
| **Bilateral Issuance Gateway** (`gateway/`) | Cloudflare Worker + Creem HMAC-SHA256 webhooks, signed cert bundles, atomic integer-cent **70/30** D1 double-entry ledger (`7/7` Vitest, `0` `tsc` errors) | [`gateway/`](gateway/) |

---

## How RuleGen Works

### 1. Compositional Proof Reuse (`lean/RuleGen/`)
- **`RuleGen.Static`**: parameter-indexed families (`StaticFamily`), monoidal products, and cost/compliance admissibility fibers ported from `FormalGen/lean/Static.lean`.
- **`RuleGen.Dyn`**: discrete dynamical transition systems (`DynObj`, `DynMor`, `DynMor.sim`) modeling stateful billing windows such as 5-minute / 1-hour Prompt Cache TTL trajectories.
- **`RuleGen.CostAlgebra`**: exact integer micro-dollar (`Nat`, `$1 = 1_000_000 microusd`) monotone cost transforms (`h_mono`, `h_nonincreasing`), additive latency upper bounds, strict data-residency compatibility (`US | EU | APAC | GLOBAL`), semantic equivalence classes, SHA-256 documentation attestations, sequential composition (`≫`), parallel cross-artery tensor (`⊗`), and `MissingMorphismGap` / `AlperHealTheorem`.
- **`RuleGen.Examples`**: 3 concrete cross-artery chains (`86.25%`–`92%` savings), a 5m TTL trajectory proof via `DynMor.sim`, and a concrete + universal Alper gap-closure proof.

### 2. Alper Missing-Morphism Synthesis (`rulegen interpolate`)
When vendor pricing tiers deadlock—for example, a US-resident RAG pipeline pulling 60 TB/mo over S3 internet egress while sending `>200K`-token prompts (`2×` long-context cliff) with a leading timestamp that busts byte-exact prompt-cache prefixes—RuleGen does not stop at "no solution":

1. **Failing Lean 4 Probe**: emits a Lean 4 proof probe that rejects the unbridged `gt_200k -> le_200k` + unaligned-prefix transition.
2. **Signature Inference**: derives the exact missing morphism signature $M^* : (\text{gt\_200k}, \text{cold}) \longrightarrow (\text{le\_200k}, \text{canonical\_prefix})$.
3. **Minimal Glue Verification**: runs stdlib-only [`glue/context_cliff_prefix_proxy.py`](glue/context_cliff_prefix_proxy.py) (90 lines) and [`glue/zero_egress_cache_bridge.py`](glue/zero_egress_cache_bridge.py) (87 lines) against a real `>210K`-token payload—relocating volatile timestamps/UUIDs to the suffix, splitting into lossless `<200K` chunks with identical prefix SHA-256 and `0` bytes dropped, and rewriting public egress URLs to `$0/GB` endpoints.
4. **Healed Lean 4 Certificate**: compiles and audits `certificate_interpolated.lean` with `#print axioms` asserting **0 `sorryAx`**.

```bash
uv run rulegen interpolate \
  --scenario long_context_egress_deadlock \
  --out-dir /tmp/rg_interp \
  --lean-dir lean
```

---

## Verified Cross-Artery Chains (`cartridges/ai-cloud-arteries`)

| Chain | Steps | Mode / Residency | Baseline / mo | Optimized / mo | Verified Savings |
| :--- | :---: | :--- | ---: | ---: | ---: |
| `aws_bedrock_rag_enterprise_pipeline` | 4 | Realtime / `US` | `$14,900.00` | `$4,804.88` | **67.75%** |
| `aws_r2_anthropic_batch_cache_eval` | 4 | Async 24h / `US` | `$25,800.00` | `$2,982.00` | **88.44%** |
| `gcp_vertex_gemini_long_context_pipeline` | 5 | Async 24h / `US` | `$23,200.00` | `$2,000.00` | **91.38%** |
| `azure_r2_openai_reasoning_factory` | 4 | Flex / `US` | `$17,100.00` | `$2,400.00` | **85.96%** |
| `long_context_egress_deadlock` *(Alper $M^*$)* | 4 + $M^*$ | Realtime / `US` | `$19,650.00` | `$3,203.25` | **83.70%** |

See [`benchmarks/oss-audits/REPORT.md`](benchmarks/oss-audits/REPORT.md) for live scans and zero-`sorryAx` certificates across 5 public high-star open-source AI repositories.

---

## Submit a `.morph` Cartridge (Automated Zero-`sorryAx` CI + Permanent 70/30 Split)

RuleGen is a **bilateral open cartridge protocol**. Any domain specialist—**US tariff / 19 U.S.C. § 1313 drawback brokers, cross-border tax architects, ERCOT power/battery schedulers, B2B card-interchange engineers, healthcare DRG/CPT coding auditors**—can package official public rules into a cartridge under `cartridges/<your-cartridge-id>/`:

```text
cartridges/<your-cartridge-id>/
├── manifest.yaml          # id, version, author_id, license, morphs[]
├── morphs/*.morph.yaml    # schema in ARCHITECTURE.md §2 (microusd, invariants, tos_compliant: true)
├── snapshots/*.txt        # verbatim official rule/tariff/pricing excerpts (SHA-256 pinned)
└── chains/verified_chains.yaml
```

### Submission & Verification Workflow
1. Author `.morph.yaml` rules conforming to [`ARCHITECTURE.md`](ARCHITECTURE.md) §2 with exact integer `microusd` costs, verifiable `official_url` snapshots, matching 64-hex `snapshot_sha256`, and `tos_compliant: true`.
2. Verify locally in one command:
   ```bash
   uv run rulegen validate-cartridge cartridges/<your-cartridge-id> --lean-dir lean
   ```
3. Open a Pull Request. [`.github/workflows/verify-cartridge.yml`](.github/workflows/verify-cartridge.yml) automatically builds the Lean 4 kernel, checks every snapshot SHA-256 and invariant, compiles your rules into Lean 4, and enforces **zero `sorryAx`** with axioms strictly `⊆ {propext, Classical.choice, Quot.sound}`.
4. **Permanent 70 / 30 Bilateral Split**: Once merged, every paid compliance certificate bundle or enterprise audit minted through the self-serve Cloudflare Worker + Creem gateway (`gateway/`) that invokes your `cartridge_id` writes an atomic integer-cent double-entry split to D1 (`70%` credited to your `author_id`, `30%` protocol anchor (`PROTOCOL_FEE_BPS = 3000`), verifiable via `GET /v1/ledger/splits`).

---

## Reproducible Verification Commands

Run the entire stack independently (zero mocks, zero network secrets required locally):

```bash
# 1. Build & audit pure Lean 4 kernel (0 Mathlib, 0 sorryAx)
(cd lean && lake clean && lake build)

# 2. Validate Cartridge #1 (45/45 morphs, 45/45 SHA-256, real Lean 4 audit)
uv run rulegen validate-cartridge cartridges/ai-cloud-arteries --lean-dir lean

# 3. Run Alper Missing-Morphism Interpolator (real failing probe -> M* -> >210K payload -> healed cert)
uv run rulegen interpolate \
  --scenario long_context_egress_deadlock \
  --out-dir /tmp/rg_interp \
  --lean-dir lean

# 4. Run full Python compiler, scanner, glue & Lean 4 test suite
uv run pytest -v

# 5. Run Cloudflare Worker + Creem gateway typecheck & ACID SQLite/D1 test suite
(cd gateway && pnpm install --frozen-lockfile && pnpm run typecheck && pnpm test)

# 6. Optional: Ephemeral Daytona Linux x86_64 Lean 4 cross-verification (auto-destroys sandbox in finally)
python3 scripts/verify_daytona.py --out launch/daytona_verification_receipt.json
```

---

## Repository Layout

```text
rulegen/
├── ARCHITECTURE.md            # Shared schema, microusd cost contract, Lean & gateway interfaces
├── lean/                      # Pure Lean 4 categorical kernel (Static, Dyn, CostAlgebra, Examples)
├── cartridges/                # Official-doc .morph cartridges + SHA-256 snapshots + verified chains
├── src/rulegen/               # Zero-gate Python compiler, scanner, cartridge validator, interpolator, CLI
├── glue/                      # <95-line stdlib-only Alper synthesized glue modules
├── gateway/                   # Cloudflare Worker + Creem + D1 70/30 bilateral issuance gateway
├── benchmarks/oss-audits/     # 5 real high-star OSS AI repo audits with Lean 4 certificates
├── scripts/verify_daytona.py  # Ephemeral Daytona cloud x86_64 Lean 4 cross-verifier
├── tests/                     # Real Lean 4 + >210K payload + CLI pytest suite
└── .github/workflows/         # Zero-gate community .morph cartridge Lean 4 CI
```

---

## License & Attribution

Licensed under the **Apache License, Version 2.0** — see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).

RuleGen is derived from and inspired by **FormalGen**:
> Marom, Lee and Buehler, Markus J. (2026), *"FormalGen: Agentic formalization and verification of physical mechanisms for compositional design"*, `arXiv:2611.41809`, [`lamm-mit/FormalGen`](https://github.com/lamm-mit/FormalGen) (Apache 2.0).
