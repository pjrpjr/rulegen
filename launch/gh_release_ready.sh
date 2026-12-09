#!/usr/bin/env bash
# RuleGen Stage 4 Public Launch Script (Safety-Pinned Dry-Run Default)
#
# Defaults strictly to --dry-run (performs ZERO network writes, ZERO git push,
# ZERO gh repo/release creation). Pass --fire-live ONLY after explicit founder
# "合闸" approval.
set -euo pipefail

REPO_SLUG="${RULEGEN_GH_REPO:-pjrpjr/rulegen}"
RELEASE_TAG="${RULEGEN_RELEASE_TAG:-v0.1.0}"
VISIBILITY="${RULEGEN_VISIBILITY:-public}"
MODE="dry-run"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

usage() {
  cat <<'EOF'
Usage: launch/gh_release_ready.sh [OPTIONS]

Options:
  --dry-run             Print planned release actions without executing (DEFAULT)
  --fire-live           ACTUALLY create GitHub repo, push main, tag, and publish Release
  --repo OWNER/NAME     Target GitHub repository slug (default: pjrpjr/rulegen)
  --tag TAG             Release tag (default: v0.1.0)
  --visibility VIS      public | private (default: public)
  -h, --help            Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      MODE="dry-run"
      shift
      ;;
    --fire-live)
      MODE="fire-live"
      shift
      ;;
    --repo)
      REPO_SLUG="$2"
      shift 2
      ;;
    --tag)
      RELEASE_TAG="$2"
      shift 2
      ;;
    --visibility)
      VISIBILITY="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

echo "=== RuleGen Stage 4 Release Preflight ==="
echo "Repo root:   ${REPO_ROOT}"
echo "Target repo: ${REPO_SLUG} (${VISIBILITY})"
echo "Release tag: ${RELEASE_TAG}"
echo "Mode:        ${MODE}"

cd "${REPO_ROOT}"

# 1. Verify required core files exist
REQUIRED_FILES=(
  "README.md"
  "LICENSE"
  "NOTICE"
  "ARCHITECTURE.md"
  "pyproject.toml"
  "lean/RuleGen.lean"
  "cartridges/ai-cloud-arteries/manifest.yaml"
  "scripts/verify_daytona.py"
  "launch/LAUNCH_MANIFEST.md"
  "launch/posts_ready.md"
  "launch/daytona_verification_receipt.json"
  "launch/e2e_verification_receipt.json"
)

MISSING=0
for f in "${REQUIRED_FILES[@]}"; do
  if [[ ! -f "${f}" ]]; then
    echo "MISSING required artifact: ${f}" >&2
    MISSING=1
  fi
done
if [[ "${MISSING}" -ne 0 ]]; then
  echo "PREFLIGHT FAILED: missing required release files." >&2
  exit 1
fi

if [[ -f "benchmarks/oss-audits/REPORT.md" ]]; then
  echo "OSS Audits:  PRESENT (benchmarks/oss-audits/REPORT.md)"
else
  echo "OSS Audits:  PENDING MERGE (ensure benchmarks/oss-audits/REPORT.md is merged onto main before --fire-live)"
fi

# 2. Verify JSON receipts are green and zero sandboxes leaked
python3 - <<'PY'
import json
from pathlib import Path

daytona = json.loads(Path("launch/daytona_verification_receipt.json").read_text(encoding="utf-8"))
e2e = json.loads(Path("launch/e2e_verification_receipt.json").read_text(encoding="utf-8"))

assert daytona.get("ok") is True, "Daytona cloud Lean 4 receipt is not ok"
assert daytona.get("sandbox_destroyed") is True, "Daytona sandbox_destroyed is not true"
assert daytona.get("remaining_sandboxes_after_cleanup") == 0, "Daytona remaining_sandboxes_after_cleanup != 0"
cv = daytona.get("cloud_verification") or {}
assert cv.get("sorry_ax_present") is False, "sorryAx detected in Daytona verification"

assert e2e.get("ok") is True, "Local E2E verification receipt is not ok"
assert e2e.get("all_glue_under_95_lines") is True, "Glue modules exceed 95-line cap"

print(
    f"Receipts:    PASS | Daytona Linux x86_64 Lean {cv.get('total_theorems')} thms / "
    f"{cv.get('audited_declarations')} decls (0 sorryAx, 0 leaked sandboxes) | "
    f"Local E2E {e2e.get('checks_passed')}/{e2e.get('checks_total')} PASS"
)
PY

# 3. Verify git status & branch sanity
BRANCH="$(git rev-parse --abbrev-ref HEAD)"
DIRTY="$(git status --porcelain)"
echo "Git branch:  ${BRANCH}"
if [[ -n "${DIRTY}" ]]; then
  if [[ "${MODE}" == "fire-live" ]]; then
    echo "ERROR: git working tree is dirty; commit or clean before --fire-live." >&2
    exit 1
  else
    echo "Git tree:    dirty (ok during --dry-run preflight; must be clean before --fire-live)"
  fi
else
  echo "Git tree:    clean"
fi

if [[ "${MODE}" == "fire-live" && "${BRANCH}" != "main" ]]; then
  echo "ERROR: --fire-live must run from branch 'main' (currently on '${BRANCH}')." >&2
  exit 1
fi

# 4. Verify zero secret/db leakage in tracked files
BAD_TRACKED="$(git ls-files '*.db' '*.sqlite' '*.sqlite3' '.env' '.env.*' '.dev.vars' '*.pem' '*.key')"
if [[ -n "${BAD_TRACKED}" ]]; then
  echo "ERROR: forbidden secret/DB files tracked in git: ${BAD_TRACKED}" >&2
  exit 1
fi
echo "Secret scan: PASS (0 tracked .env/.db/.key files)"

RELEASE_NOTES_CMD="gh release create ${RELEASE_TAG} --repo ${REPO_SLUG} --title \"RuleGen ${RELEASE_TAG}: Pure Lean 4 Formal Compiler for Legal AI & Cloud Cost Morphisms\" --notes-file launch/LAUNCH_MANIFEST.md"

echo ""
echo "=== Planned Stage 4 GitHub Release Commands ==="
echo "  1. gh repo create ${REPO_SLUG} --${VISIBILITY} --description \"Pure Lean 4 formal compiler, cartridge verifier, and Alper missing-morphism interpolator for legal AI & cloud cost optimization (Apache 2.0)\" --source . --remote origin --push"
echo "  2. git tag -a ${RELEASE_TAG} -m \"RuleGen ${RELEASE_TAG}\""
echo "  3. git push origin ${RELEASE_TAG}"
echo "  4. ${RELEASE_NOTES_CMD}"

if [[ "${MODE}" == "dry-run" ]]; then
  echo ""
  echo "DRY-RUN COMPLETE: Stage 4 safety pin is ARMED and ENGAGED."
  echo "ZERO remote commands were executed. Pass --fire-live only after explicit founder approval."
  exit 0
fi

# === LIVE EXECUTION PATH (ONLY REACHED WITH --fire-live) ===
if [[ ! -f "benchmarks/oss-audits/REPORT.md" ]]; then
  echo "ERROR: benchmarks/oss-audits/REPORT.md missing on main; merge oss-auditor before --fire-live." >&2
  exit 1
fi

if git remote get-url origin >/dev/null 2>&1; then
  git push -u origin main
else
  gh repo create "${REPO_SLUG}" \
    "--${VISIBILITY}" \
    --description "Pure Lean 4 formal compiler, cartridge verifier, and Alper missing-morphism interpolator for legal AI & cloud cost optimization (Apache 2.0)" \
    --source . \
    --remote origin \
    --push
fi

if ! git rev-parse "${RELEASE_TAG}" >/dev/null 2>&1; then
  git tag -a "${RELEASE_TAG}" -m "RuleGen ${RELEASE_TAG}"
fi
git push origin "${RELEASE_TAG}"

gh release create "${RELEASE_TAG}" \
  --repo "${REPO_SLUG}" \
  --title "RuleGen ${RELEASE_TAG}: Pure Lean 4 Formal Compiler for Legal AI & Cloud Cost Morphisms" \
  --notes-file launch/LAUNCH_MANIFEST.md

echo "LIVE RELEASE COMPLETE: https://github.com/${REPO_SLUG}/releases/tag/${RELEASE_TAG}"
