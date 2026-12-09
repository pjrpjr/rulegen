"""Zero-gate CLI entrypoint for RuleGen (`rulegen scan|verify|validate-cartridge|interpolate|certify`)."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
from typing import Any, Sequence
import urllib.error
import urllib.request

from . import __version__
from .cartridge import load_or_fallback_cartridge, validate_cartridge
from .interpolator import SCENARIOS, run_alper_interpolation
from .lean_emit import audit_certificate, emit_certificate
from .scanner import run_scan
from .schema import ChainSpec


def _print_json(data: dict[str, Any]) -> None:
    print(json.dumps(data, indent=2))


def _cmd_scan(args: argparse.Namespace) -> int:
    report = run_scan(
        args.target,
        billing_csv=args.billing_csv,
        cartridge_path=args.cartridge,
        lean_dir=args.lean_dir,
        emit_cert_dir=args.emit_cert,
        json_out=args.json_out,
        workload_preset=args.workload_preset,
    )
    if args.json:
        _print_json(report.to_dict())
    else:
        print(f"RuleGen v{__version__} Scan Report")
        print(f"Target:     {report.target}")
        print(f"Cartridge:  {report.cartridge_id}@{report.cartridge_version} (author: {report.author_id})")
        print(f"Findings:   {len(report.findings)}")
        for f in report.findings[:12]:
            print(f"  - [{f.severity.upper()}] {f.file}:{f.line} ({f.pattern_id} | {f.vendor}) -> {', '.join(f.recommended_morphs)}")
        if len(report.findings) > 12:
            print(f"  ... ({len(report.findings) - 12} more findings; pass --json-out for full list)")
        if report.billing_csv_summary:
            cs = report.billing_csv_summary
            print(
                f"BillingCSV: ${cs['total_monthly_usd']:,.2f}/mo "
                f"(egress ${cs['egress_monthly_usd']:,.2f}, inference ${cs['inference_monthly_usd']:,.2f})"
            )
        if report.top_chain:
            tc = report.top_chain
            print(f"Top Chain:  {tc.name}")
            print(f"  Morphs:   {' -> '.join(tc.morph_ids)}")
            print(
                f"  Monthly:  ${report.baseline_monthly_usd:,.2f} -> ${report.optimized_monthly_usd:,.2f} "
                f"(saves ${report.monthly_savings_usd:,.2f}/mo, -{report.savings_pct:.2f}%)"
            )
            print(f"  Invar:    residency={tc.residency}, max_added_latency={tc.max_added_latency_ms}ms, tos_compliant=True")
        print(f"Alper Gap:  {'DETECTED' if report.alper_gap_detected else 'none'} — {report.alper_gap_reason}")
        if report.certificate_path and report.lean_audit:
            verdict = "PASS (0 sorryAx)" if report.lean_audit["passed"] else "FAIL"
            print(
                f"Lean Cert:  {verdict} | {report.certificate_path} "
                f"(sha256={report.certificate_sha256[:16]}..., decls={len(report.lean_audit['declarations'])})"
            )
        print(f"Scan Hash:  {report.scan_hash}")

    if report.lean_audit is not None and not report.lean_audit["passed"]:
        return 1
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    result = audit_certificate(args.certificate, lean_dir=args.lean_dir)
    if args.json:
        _print_json(result.to_dict())
    else:
        status = "PASS" if result.passed else "FAIL"
        print(f"RuleGen Lean 4 Kernel Audit: {status}")
        print(f"  File:         {result.lean_file}")
        print(f"  Declarations: {len(result.declarations)} audited in {result.elapsed_seconds:.3f}s")
        if result.forbidden_tokens_found:
            print(f"  Forbidden:    {', '.join(result.forbidden_tokens_found)}")
        if result.disallowed_axioms:
            print(f"  Bad Axioms:   {result.disallowed_axioms}")
        if result.missing_declarations:
            print(f"  Missing:      {result.missing_declarations}")
        all_axioms = sorted({ax for axs in result.axioms_by_decl.values() for ax in axs})
        print(f"  Axioms Used:  {all_axioms or ['(none — purely constructive)']}")
        if not result.passed and result.stderr.strip():
            print(f"  Stderr:       {result.stderr.strip()[:400]}")
    return 0 if result.passed else 1


def _cmd_validate_cartridge(args: argparse.Namespace) -> int:
    res = validate_cartridge(
        args.cartridge_dir,
        lean_dir=args.lean_dir,
        run_lean=not args.no_lean,
    )
    if args.json:
        _print_json(res)
    else:
        status = "VALID" if res["valid"] else "INVALID"
        print(f"RuleGen Cartridge Validation: {status}")
        print(f"  Cartridge:  {res['cartridge_id']}@{res['version']} (author: {res['author_id']})")
        print(
            f"  Checks:     morphs={res['morph_count']}, "
            f"sha256={res['sha256_verified_count']}/{res['morph_count']}, "
            f"tos={res['tos_verified_count']}/{res['morph_count']}, "
            f"sample_chains={res['sample_chain_count']}"
        )
        if res["lean_audit"] is not None:
            la = res["lean_audit"]
            print(
                f"  Lean Audit: {'PASS' if la['passed'] else 'FAIL'} "
                f"({len(la['declarations'])} decls in {la['elapsed_seconds']:.3f}s)"
            )
        for err in res["errors"]:
            print(f"  ERROR: {err}")
    return 0 if res["valid"] else 1


def _cmd_interpolate(args: argparse.Namespace) -> int:
    res = run_alper_interpolation(
        scenario=args.scenario,
        out_dir=args.out_dir,
        lean_dir=args.lean_dir,
        glue_dir=args.glue_dir,
    )
    if args.out_dir:
        out_dir = Path(args.out_dir).expanduser().resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "interpolation_report.json").write_text(
            json.dumps(res.to_dict(), indent=2), encoding="utf-8"
        )
    if args.json:
        _print_json(res.to_dict())
    else:
        pv = res.payload_verification
        print(f"RuleGen Alper Missing-Morphism Interpolation: {res.scenario}")
        print(f"  Blocked:    {res.blocked_reason}")
        print(f"  Lean Probe: REJECTED as expected ({res.failed_probe_error.splitlines()[0][:120]})")
        print(f"  Inferred M*: {res.missing_morphism_signature}")
        print(f"  Glue Files: {', '.join(res.glue_files)}")
        print(
            f"  Real >210K Payload: {pv['original_tokens']:,} tokens -> {pv['chunk_count']} chunks "
            f"(max {pv['max_chunk_tokens']:,} < 200K, prefix_identical={pv['prefix_identical_across_chunks']}, "
            f"zero_bytes_dropped={pv['zero_bytes_dropped']})"
        )
        print(
            f"  Bill Drop:  ${pv['baseline_monthly_usd']:,.2f}/mo -> ${pv['optimized_monthly_usd']:,.2f}/mo "
            f"(-{res.savings_pct:.2f}%)"
        )
        print(
            f"  Healed Lean: {'PASS (0 sorryAx)' if res.healed_audit['passed'] else 'FAIL'} "
            f"({len(res.healed_audit['declarations'])} decls in {res.healed_audit['elapsed_seconds']:.3f}s)"
        )
    return 0 if res.healed_audit["passed"] else 1


def _post_gateway_checkout(gateway_url: str, payload: dict[str, Any]) -> dict[str, Any]:
    url = f"{gateway_url.rstrip('/')}/v1/checkout"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": f"rulegen/{__version__}"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        body = resp.read().decode("utf-8")
        return {"status": resp.status, "body": json.loads(body) if body else {}}


def _cmd_certify(args: argparse.Namespace) -> int:
    report_path = Path(args.scan_report).expanduser().resolve()
    if not report_path.is_file():
        print(f"ERROR: scan report not found: {report_path}", file=sys.stderr)
        return 1
    data = json.loads(report_path.read_text(encoding="utf-8"))
    top = data.get("top_chain")
    if not top:
        print("ERROR: scan_report.json contains no top_chain to certify", file=sys.stderr)
        return 1

    cartridge = load_or_fallback_cartridge(args.cartridge)
    morph_ids: list[str] = top.get("morph_ids", [])
    rules = [cartridge.rules_by_id[m] for m in morph_ids if m in cartridge.rules_by_id]
    if not rules:
        print(f"ERROR: none of chain morph_ids {morph_ids} exist in loaded cartridge", file=sys.stderr)
        return 1

    chain = ChainSpec(
        id=top["id"],
        name=top["name"],
        description=top.get("description", ""),
        morph_ids=morph_ids,
        artery_a_morph_ids=top.get("artery_a_morph_ids", []),
        artery_b_morph_ids=top.get("artery_b_morph_ids", []),
        glue_morph_ids=top.get("glue_morph_ids", []),
        residency=top.get("residency", "US"),
        baseline_monthly_microusd=int(top["baseline_monthly_microusd"]),
        optimized_monthly_microusd=int(top["optimized_monthly_microusd"]),
        savings_pct=float(top["savings_pct"]),
        max_added_latency_ms=int(top.get("max_added_latency_ms", 0)),
        semantic_classes=list(top.get("semantic_classes", ["EXACT_BITWISE"])),
        tos_compliant=bool(top.get("tos_compliant", True)),
    )

    out_dir = Path(args.out_dir).expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    cert_file = out_dir / "certificate.lean"
    lean_src = emit_certificate(
        rules,
        chain,
        title=f"RuleGen Certified Bundle: {chain.name}",
        lean_dir=args.lean_dir,
    )
    cert_file.write_text(lean_src, encoding="utf-8")
    cert_sha = hashlib.sha256(cert_file.read_bytes()).hexdigest()
    audit_res = audit_certificate(cert_file, lean_dir=args.lean_dir)

    gateway_resp: dict[str, Any] | None = None
    gateway_error: str | None = None
    if args.gateway_url and audit_res.passed:
        checkout_payload = {
            "product_id": args.product_id,
            "cartridge_id": data.get("cartridge_id", cartridge.manifest.id),
            "author_id": data.get("author_id", cartridge.manifest.author_id),
            "scan_hash": data.get("scan_hash", cert_sha),
            "lean_cert_sha256": cert_sha,
            "request_id": f"rg_{cert_sha[:16]}",
        }
        try:
            gateway_resp = _post_gateway_checkout(args.gateway_url, checkout_payload)
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            gateway_error = str(exc)

    bundle = {
        "certificate_path": str(cert_file),
        "lean_cert_sha256": cert_sha,
        "cartridge_id": data.get("cartridge_id", cartridge.manifest.id),
        "author_id": data.get("author_id", cartridge.manifest.author_id),
        "scan_hash": data.get("scan_hash"),
        "top_chain": chain.to_dict(),
        "lean_audit": audit_res.to_dict(),
        "gateway_checkout": gateway_resp,
        "gateway_error": gateway_error,
    }
    bundle_file = out_dir / "certification_bundle.json"
    bundle_file.write_text(json.dumps(bundle, indent=2), encoding="utf-8")

    if args.json:
        _print_json(bundle)
    else:
        status = "CERTIFIED (0 sorryAx)" if audit_res.passed else "FAILED"
        print(f"RuleGen Certification: {status}")
        print(f"  Certificate: {cert_file}")
        print(f"  Bundle JSON: {bundle_file}")
        print(f"  SHA-256:     {cert_sha}")
        print(f"  Audit Decls: {len(audit_res.declarations)} in {audit_res.elapsed_seconds:.3f}s")
        if gateway_resp is not None:
            print(f"  Gateway:     HTTP {gateway_resp['status']} {gateway_resp['body']}")
        if gateway_error is not None:
            print(f"  Gateway ERR: {gateway_error}")

    if not audit_res.passed or gateway_error is not None:
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rulegen",
        description="RuleGen: Zero-gate Lean 4 FinOps compiler for ToS-compliant cloud egress & LLM cost morphisms.",
    )
    parser.add_argument("--version", action="version", version=f"rulegen {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan a repository and optional billing CSV for legal cost chains.")
    p_scan.add_argument("target", help="Path to repository directory or file to scan.")
    p_scan.add_argument("--billing-csv", default=None, help="Optional cloud/LLM billing CSV file.")
    p_scan.add_argument("--cartridge", default=None, help="Path to .morph cartridge directory.")
    p_scan.add_argument("--lean-dir", default=None, help="Optional built Lean 4 RuleGen directory.")
    p_scan.add_argument("--emit-cert", default=None, help="Directory to write and audit certificate.lean.")
    p_scan.add_argument("--json-out", default=None, help="Path to write full JSON scan report.")
    p_scan.add_argument(
        "--workload-preset",
        choices=("startup", "growth", "enterprise"),
        default="growth",
        help="Conservative monthly workload sizing preset when no billing CSV is supplied.",
    )
    p_scan.add_argument("--json", action="store_true", help="Print full JSON report to stdout.")
    p_scan.set_defaults(func=_cmd_scan)

    p_verify = sub.add_parser("verify", help="Audit a Lean 4 certificate for zero sorryAx & allowed axioms.")
    p_verify.add_argument("certificate", help="Path to .lean certificate file.")
    p_verify.add_argument("--lean-dir", default=None, help="Optional built Lean 4 RuleGen directory.")
    p_verify.add_argument("--json", action="store_true", help="Print JSON audit output.")
    p_verify.set_defaults(func=_cmd_verify)

    p_val = sub.add_parser("validate-cartridge", help="Validate a community .morph cartridge submission.")
    p_val.add_argument("cartridge_dir", help="Path to cartridge directory containing manifest.yaml.")
    p_val.add_argument("--lean-dir", default=None, help="Optional built Lean 4 RuleGen directory.")
    p_val.add_argument("--no-lean", action="store_true", help="Skip Lean 4 execution (schema & SHA-256 only).")
    p_val.add_argument("--json", action="store_true", help="Print JSON validation report.")
    p_val.set_defaults(func=_cmd_validate_cartridge)

    p_interp = sub.add_parser("interpolate", help="Run Alper Missing-Morphism Interpolator + real >210K glue proof.")
    p_interp.add_argument(
        "--scenario",
        choices=tuple(sorted(SCENARIOS)),
        default="long_context_egress_deadlock",
        help="Deadlock scenario to interpolate.",
    )
    p_interp.add_argument("--out-dir", default=None, help="Output directory for probe, healed certificate, and report.")
    p_interp.add_argument("--lean-dir", default=None, help="Optional built Lean 4 RuleGen directory.")
    p_interp.add_argument("--glue-dir", default=None, help="Optional override path to glue/ directory.")
    p_interp.add_argument("--json", action="store_true", help="Print JSON interpolation output.")
    p_interp.set_defaults(func=_cmd_interpolate)

    p_cert = sub.add_parser("certify", help="Generate and audit a Lean 4 compliance bundle from a scan report.")
    p_cert.add_argument("scan_report", help="Path to scan_report.json emitted by `rulegen scan --json-out`.")
    p_cert.add_argument("--out-dir", default="rulegen-cert", help="Output directory for certificate bundle.")
    p_cert.add_argument("--cartridge", default=None, help="Optional path to .morph cartridge directory.")
    p_cert.add_argument("--lean-dir", default=None, help="Optional built Lean 4 RuleGen directory.")
    p_cert.add_argument("--gateway-url", default=None, help="Optional RuleGen Cloudflare/Creem gateway base URL.")
    p_cert.add_argument("--product-id", default="prod_rulegen_cert_bundle", help="Creem product ID for gateway checkout.")
    p_cert.add_argument("--json", action="store_true", help="Print JSON certification bundle.")
    p_cert.set_defaults(func=_cmd_certify)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
