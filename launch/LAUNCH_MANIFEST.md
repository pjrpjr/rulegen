# RuleGen `v0.1.0` — Stage 4 Public Launch Manifest (SAFETY PIN ARMED)

> **STATUS: ARMED — NOT FIRED.**
> Zero public GitHub repos created, zero `git push`, zero Cloudflare prod deployments, zero HN/Reddit/GitHub posts sent.
> Execute the commands below **ONLY** after explicit founder **"合闸"** approval.

---

## 0. Pre-Launch Verification Gate (All Local & Cloud Receipts)

Verify every prerequisite before pulling the safety pin:

- [x] **Daytona Cloud Linux `x86_64` Lean 4 Cross-Verification**: PASS — `omega-foundry-fullstack-v2`, Lean `4.36.0`, `lake build` (`4.599s`), `#print axioms` `170/170` decls / `74` theorems (`0.669s`), `0` `sorryAx`, axioms `⊆ {propext, Classical.choice, Quot.sound}`, `sandbox_destroyed: true`, `items: []` (`0` leaked sandboxes). Receipt: [`launch/daytona_verification_receipt.json`](daytona_verification_receipt.json).
- [x] **Local End-to-End Integration Suite**: PASS (`6/6` checks) — `validate-cartridge` (`45/45` morphs, `45/45` SHA-256, `150/150` Lean decls, `0` `sorryAx`), `interpolate` (`long_context_egress_deadlock`, failing probe -> `M*` -> real `430,403`-token payload into `3` lossless chunks max `177,844` -> healed Lean cert `38/38` decls `0` `sorryAx`, `-88.01%`), `uvx` zero-gate execution (`--help` & `validate-cartridge`), **19/19** `pytest`, and `gateway` `pnpm typecheck` (`0` errors) + **7/7** Vitest. Receipt: [`launch/e2e_verification_receipt.json`](e2e_verification_receipt.json).
- [x] **Glue Line-Cap Audit**: `glue/context_cliff_prefix_proxy.py` (`90` lines) & `glue/zero_egress_cache_bridge.py` (`87` lines) — both strictly `<95` lines, stdlib-only.
- [x] **Secret & Hygiene Gate**: Zero hardcoded API keys, zero tracked `.env`/`.db`/`.sqlite`/`.key` files.
- [x] **5 Real High-Star OSS AI Repo Audits**: PASS (`5/5` repos, `606,396` combined live stars — `langgenius/dify`, `open-webui/open-webui`, `BerriAI/litellm`, `infiniflow/ragflow`, `browser-use/browser-use`; `1,728` raw `file:line` findings; `5/5` independent Lean 4 certificates `40/40` decls, `0` `sorryAx`). Report: [`benchmarks/oss-audits/REPORT.md`](../benchmarks/oss-audits/REPORT.md).
- [x] **Merge Final Swarm Branches onto `main`**: All 6 Swarm worker branches (`lean-kernel`, `cartridge-smith`, `compiler-cli`, `gateway-smith`, `oss-auditor`, `verifier-packager`) merged cleanly into `main`, worktrees removed, and all 6 Swarm workers killed.

---

## 1. GitHub Public Repository & `v0.1.0` Release (1 Command)

Run from `/Users/a1-6/Documents/rulegen` on branch `main`:

```bash
# Dry-run preflight (safe, zero network writes):
./launch/gh_release_ready.sh --dry-run

# PULL PIN — execute ONLY after founder "合闸":
./launch/gh_release_ready.sh --fire-live --repo pjrpjr/rulegen --tag v0.1.0
```

What `--fire-live` executes:
1. `gh repo create pjrpjr/rulegen --public --source . --remote origin --push` (Apache 2.0 repo + `NOTICE` attributing `lamm-mit/FormalGen`).
2. `git tag -a v0.1.0 -m "RuleGen v0.1.0"` and `git push origin v0.1.0`.
3. `gh release create v0.1.0` with release notes.
4. Triggers `.github/workflows/verify-cartridge.yml` on `main` to produce a public green GitHub Actions Lean 4 CI badge.

---

## 2. Cloudflare Worker + D1 + Creem Bilateral Gateway Deploy

Run from `/Users/a1-6/Documents/rulegen/gateway`:

```bash
# 1. Create production D1 database and copy returned database_id into gateway/wrangler.toml
npx wrangler d1 create rulegen-ledger

# 2. Apply schema (cartridge_registry, orders, certificates, royalty_ledger)
npx wrangler d1 execute rulegen-ledger --remote --file=./schema.sql

# 3. Provision production secrets interactively (NEVER commit secrets to git)
npx wrangler secret put CREEM_API_KEY
npx wrangler secret put CREEM_WEBHOOK_SECRET
npx wrangler secret put RULEGEN_SIGNING_SECRET

# 4. Deploy Worker to Cloudflare edge
npx wrangler deploy

# 5. Live health check
curl -fsSL https://api.rulegen.dev/health
```

After deployment:
- Configure Creem webhook URL `https://api.rulegen.dev/v1/webhooks/creem` for `checkout.completed` events using the same `CREEM_WEBHOOK_SECRET`.
- Register `ai-cloud-arteries` manifest via `POST /v1/cartridges/verify-manifest` so cartridge SHA-256 pinning is active on day 1.

---

## 3. Public Technical Distribution (Zero-Hype Receipt Posts)

Ready-to-paste drafts are staged in [`launch/posts_ready.md`](posts_ready.md):

1. **Show HN** (`https://news.ycombinator.com/submit`): Lean 4 proof-reuse kernel (`FormalGen` derivation) + 45 official-doc morphs + Alper `<95`-line glue synthesis + 5 OSS repo audits.
2. **`r/aws`**: NAT Gateway / S3 Internet Egress / Cross-AZ / Bedrock PrivateLink & Prompt Caching formal chains (`67.75%`–`88.44%` verified savings, zero ToS workarounds).
3. **`r/FinOps`**: Exact integer `microusd` cost algebra, SHA-256 vendor-doc pinning, reproducible `certificate.lean` compliance artifacts, and community `.morph` cartridge 70/30 revenue split.
4. **`r/LocalLLaMA`**: Breaking the `>200K` long-context `2×` cliff + cache-busting timestamp prefix deadlock with a 90-line stdlib Python proxy + Lean 4 certificate.
5. **`lamm-mit/FormalGen` Community Discussion**: Concrete non-materials application of `FormalGen`'s `Static.lean`/`Dyn.lean` proof-reuse architecture (`arXiv:2611.41809`) to cloud/AI billing rules, preserving Apache 2.0 attribution.

---

## 4. Post-Launch Verification Checklist

- [ ] Public GitHub Actions workflow `.github/workflows/verify-cartridge.yml` green on `main`.
- [ ] Cold stranger test: `uvx --from git+https://github.com/pjrpjr/rulegen rulegen scan .` exits `0` in `<60s`.
- [ ] Live gateway `GET /health` returns `200 OK` and `GET /v1/ledger/splits` returns `200 OK`.
- [ ] External watch active for first real stranger stars/clones, community `.morph` cartridge PRs, or Creem checkout receipts.
