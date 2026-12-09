# RuleGen — Stage 4 Public Distribution Drafts (ARMED — DO NOT POST BEFORE 合闸)

All claims below are strictly grounded in verified receipts in `launch/daytona_verification_receipt.json`, `launch/e2e_verification_receipt.json`, `cartridges/ai-cloud-arteries/`, and `benchmarks/oss-audits/REPORT.md`.
Before posting, replace `<GITHUB_URL>` with the live repository URL (default `https://github.com/pjrpjr/rulegen`) and optionally paste the 5-row summary table from `benchmarks/oss-audits/REPORT.md`.

---

## 1. Show HN

**Title:** `Show HN: RuleGen – Pure Lean 4 FinOps compiler for ToS-compliant cloud egress & LLM cost rules (0 sorryAx)`

**URL:** `<GITHUB_URL>`

**Top-level comment:**
> I built RuleGen (Apache 2.0), a pure Lean 4 compiler and zero-gate CLI (`uvx rulegen scan .`) that models official cloud egress and LLM pricing tiers as composable category-theoretic morphisms instead of ad-hoc heuristics.
>
> **Origin:** RuleGen extracts the categorical proof-reuse kernel (`Static.lean` + `Dyn.lean`) from MIT's Apache 2.0 `lamm-mit/FormalGen` (Marom & Buehler, 2026, `arXiv:2611.41809`) and removes Mathlib so the entire kernel builds from scratch in `<5s` on Lean 4.36.0.
>
> **What is actually verified in this release:**
> - **Pure Lean 4 kernel (`lean/`):** 74 proved theorems, 170 total declarations, **0 `sorryAx`**, **0 `admit`**, **0 `native_decide`**, axioms strictly `⊆ {propext, Classical.choice, Quot.sound}` (95/170 completely axiom-free). Cross-verified on both Apple Silicon macOS and Ubuntu 24.04 Linux `x86_64` (`lake build` in `4.60s`, `#print axioms` audit `170/170` in `0.67s`).
> - **Type-level compliance invariants (`RuleGen.CostAlgebra`):** costs are exact `Nat` micro-dollars (`$1 = 1,000,000 microusd`), latency deltas are bounded, data residency (`US | EU | APAC | GLOBAL`) is transitive, and `h_tos : tosCompliant = true` makes non-ToS workarounds unrepresentable.
> - **Cartridge #1 (`cartridges/ai-cloud-arteries`):** 45 official-documentation rules (`19` cloud egress + `24` AI inference incl. `15` dynamic Prompt Cache TTL morphs + `2` cross-artery glue) with 45/45 SHA-256 documentation snapshots across 21 vendor pricing pages. Four 4–5 step cross-artery chains reduce modeled monthly bills by **67.75%–91.38%**.
> - **Alper Missing-Morphism Interpolator (`rulegen interpolate`):** when vendor switches deadlock (e.g., S3 internet egress + `>200K`-token `2×` long-context cliff + leading timestamp busting byte-exact prompt caches), RuleGen runs a failing Lean 4 probe, derives the missing morphism signature `M*`, executes two `<95`-line stdlib-only Python proxies (`glue/context_cliff_prefix_proxy.py` [90 lines] and `glue/zero_egress_cache_bridge.py` [87 lines]) on a real `>210K`-token payload with zero bytes dropped and identical prefix SHA-256, and emits a healed `certificate_interpolated.lean` (0 `sorryAx`).
> - **5 OSS repo benchmarks:** `benchmarks/oss-audits/REPORT.md` lists real `file:line` findings and independently verifiable `certificate.lean` files from 5 public AI repos.
> - **Open `.morph` cartridge protocol:** domain experts (tariffs/drawback, tax, ERCOT power, interchange, medical coding) can submit `.morph` cartridges via PR; GitHub Actions runs real Lean 4 zero-`sorryAx` verification automatically, and the Cloudflare/Creem gateway (`gateway/`) implements a 70/30 integer-cent double-entry split for paid compliance bundles.
>
> Reproduce locally: `uv run rulegen validate-cartridge cartridges/ai-cloud-arteries --lean-dir lean` and `uv run rulegen interpolate --scenario long_context_egress_deadlock --lean-dir lean`. Happy to take critiques on the cost algebra, Lean kernel, or pricing edge cases.

---

## 2. `r/aws`

**Title:** `We compiled 45 official AWS/GCP/Azure/LLM pricing & egress docs into a pure Lean 4 verifier (zero sorryAx, zero ToS tricks)`

**Body:**
> Most FinOps tools flag one line at a time ("you have a NAT Gateway") without proving that replacing a 4-hop storage + inference path preserves US/EU data residency, latency budgets, and ToS compliance.
>
> We open-sourced **RuleGen** (`<GITHUB_URL>`, Apache 2.0):
>
> - Every AWS/cloud rule is a `.morph.yaml` morphism pinned by SHA-256 to a verbatim excerpt of official vendor pricing docs (AWS NAT Gateway `$0.045/GB` -> S3/DynamoDB Gateway VPC Endpoint `$0.00/GB`, S3 Internet Egress `$0.09/GB` -> CloudFront Origin / Cloudflare R2 `$0.00/GB`, Cross-AZ `$0.02/GB` -> Same-AZ co-location, AWS EC2 -> Bedrock PrivateLink + Bedrock Prompt Caching / Batch).
> - Each morphism compiles into Lean 4 (`lean/RuleGen/CostAlgebra.lean`, 74 theorems, zero Mathlib, zero `sorryAx`) with exact `Nat` micro-dollar arithmetic (`$1 = 1_000_000`), residency transitivity (`US`/`EU`/`APAC`/`GLOBAL`), additive latency bounds, and a type-level `h_tos : tosCompliant = true` proof.
> - Verified AWS cross-artery examples in `cartridges/ai-cloud-arteries/chains/verified_chains.yaml`:
>   - **Interactive US RAG (`aws_bedrock_rag_enterprise_pipeline`, 4 steps, `max_added_latency_ms = 0`):** `$14,900.00 -> $4,804.88/mo` (**67.75% saved**), accounting for real 1.25× 5m cache write overhead.
>   - **Async Eval (`aws_r2_anthropic_batch_cache_eval`, 4 steps):** `$25,800.00 -> $2,982.00/mo` (**88.44% saved**).
>
> You can audit your own Terraform/Python/YAML repo locally with `uvx rulegen scan .` and inspect the emitted `certificate.lean` via `uv run rulegen verify certificate.lean`. Also linked in `benchmarks/oss-audits/REPORT.md`: real scans and zero-`sorryAx` certificates on 5 public AI repos.

---

## 3. `r/FinOps`

**Title:** `Open-source Lean 4 FinOps compiler: exact micro-dollar cost proofs, SHA-256 vendor-doc pinning, and open .morph cartridges`

**Body:**
> A recurring bottleneck in FinOps automation is engineering veto: cost recommendations are heuristic, vendor pricing tiers interact across storage egress and LLM inference, and nobody wants to sign off on a refactor without formal residency/latency/ToS guarantees.
>
> We built **RuleGen** (`<GITHUB_URL>`, Apache 2.0) to make multi-step cost refactors machine-checkable:
>
> 1. **Exact integer arithmetic (`microusd`):** `$0.045/GB = 45_000`, `$3.00/1M tokens = 3_000_000`. Zero floating-point drift; monotonicity (`h_mono`) and non-increasing spend (`h_nonincreasing`) are proved in Lean 4 across 3–5 step compositions (`≫`) and parallel cloud⊗AI tensors (`⊗`).
> 2. **45 verified official-doc rules in Cartridge #1 (`cartridges/ai-cloud-arteries`):** 19 cloud egress + 24 AI inference (15 stateful Prompt Cache TTL rules modeled with `Dyn.lean`) + 2 cross-artery co-location morphs, 45/45 SHA-256 pinned across 21 official pricing pages.
> 3. **Reproducible compliance artifact:** `uvx rulegen scan . --billing-csv bill.csv --emit-cert ./cert` emits `certificate.lean` audited via `#print axioms` (strictly `0 sorryAx`).
> 4. **Open `.morph` cartridge protocol:** domain specialists in other hard-rule cost domains (US tariff/drawback, cross-border tax, ERCOT power, B2B card interchange, medical coding) can submit PRs under `cartridges/`—CI runs automated Lean 4 verification, and the self-serve Cloudflare/Creem gateway (`gateway/`) splits paid compliance bundle revenue 70/30 (`author_id` / protocol) in an atomic integer-cent D1 double-entry ledger.
>
> Full reproducible receipts (`launch/daytona_verification_receipt.json`, `launch/e2e_verification_receipt.json`, `benchmarks/oss-audits/REPORT.md`) are committed in-repo.

---

## 4. `r/LocalLLaMA`

**Title:** `Breaking the >200K LLM 2x pricing cliff + cache-busting timestamp trap with a 90-line stdlib proxy and a Lean 4 proof`

**Body:**
> Two silent LLM billing traps regularly stack together in production RAG/agent pipelines:
> 1. Crossing 200K input tokens triggers a **2× input pricing cliff** on long-context tiers (Anthropic Claude / Gemini Pro).
> 2. Injecting a dynamic timestamp, UUID, or `request_id` at the top of the system prompt destroys byte-exact Prompt Cache prefix matching (losing 75%–90% cached-read discounts).
>
> As part of **RuleGen** (`<GITHUB_URL>`, Apache 2.0), we implemented an **Alper Missing-Morphism Interpolator** (`uv run rulegen interpolate --scenario long_context_egress_deadlock --lean-dir lean`):
>
> - First, Lean 4 rejects the unbridged chain (`gt_200k` unaligned prefix cannot unify with `le_200k` cached prefix).
> - RuleGen infers the missing morphism signature `M*` and runs two stdlib-only, `<95`-line Python proxies:
>   - `glue/context_cliff_prefix_proxy.py` (**90 lines**, zero third-party deps): relocates volatile timestamps/UUIDs/`request_id`s from the system prefix to the request suffix and splits large documents into lossless `<200K` chunks with identical prefix SHA-256 and `0` bytes dropped.
>   - `glue/zero_egress_cache_bridge.py` (**87 lines**, zero third-party deps): rewrites public S3/GCS/Azure egress URLs to `$0/GB` VPC Gateway / Bandwidth Alliance routes while preserving residency and deterministic prefix-hash sticky routing inside 5m/1h TTL windows.
> - On a real `430,403`-token test payload, the proxy splits into 3 lossless chunks (max `177,844 < 200K` tokens, identical prefix SHA-256, `0` bytes dropped) and Lean 4 audits the healed `certificate_interpolated.lean` with **0 `sorryAx`**.
>
> Everything is pure stdlib Python + zero-Mathlib Lean 4 (`uv run pytest -v` reproduces the full probe -> glue -> healed proof loop locally).

---

## 5. `lamm-mit/FormalGen` Community Discussion / Attribution Post

**Title:** `Applying FormalGen's Static/Dyn categorical proof-reuse kernel outside materials science: RuleGen (cloud & AI cost algebra, zero Mathlib)`

**Body:**
> Thank you to Lee Marom and Markus J. Buehler for releasing `lamm-mit/FormalGen` (`arXiv:2611.41809`) under Apache 2.0.
>
> We built an Apache 2.0 derivative project, **RuleGen** (`<GITHUB_URL>`, full attribution in `NOTICE`), that ports FormalGen's `Static.lean` (`StaticFamily`, monoidal products, admissibility fibers) and `Dyn.lean` (`DynObj`, `DynMor`, `DynMor.sim` multi-step trajectory preservation) into a zero-Mathlib Lean 4 kernel (`lean/RuleGen/`) for compositional verification of legal cloud-egress and AI-inference cost optimizations:
>
> - **`RuleGen.Static` & `RuleGen.Dyn`**: zero-Mathlib pure Lean 4.36.0 port modeling parameter-indexed compliance fibers and discrete stateful Prompt Cache TTL windows (`DynMor.sim` induction over request trajectories).
> - **`RuleGen.CostAlgebra`**: exact `Nat` micro-dollar monotone cost transforms, additive latency upper bounds, residency transitivity, type-level ToS compliance (`h_tos : tosCompliant = true`), parallel cross-artery tensor (`⊗`), and `MissingMorphismGap` / `AlperHealTheorem` for synthesizing `<95`-line missing glue morphisms when existing primitives cannot compose.
> - **Build & audit metrics**: 74 proved theorems, 170 total declarations, **0 `sorryAx`**, axioms strictly `⊆ {propext, Classical.choice, Quot.sound}` (`95/170` axiom-free), clean `lake build` in `<5s` on both macOS ARM64 and Linux `x86_64`.
>
> Sharing this in case FormalGen contributors or users are interested in non-wet-lab compositional domains where official public specifications can be verified immediately without experimental lag.
