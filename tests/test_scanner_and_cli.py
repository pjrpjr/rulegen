"""End-to-end tests for repository/CSV scanner and all 5 zero-gate CLI subcommands."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import threading
from typing import Any

from rulegen.cli import main as cli_main
from rulegen.scanner import parse_billing_csv, scan_codebase


def test_scanner_detects_all_artery_cliffs_and_skips_ignored(sample_repo: Path) -> None:
    findings = scan_codebase(sample_repo)
    pids = {f.pattern_id for f in findings}
    files = {f.file for f in findings}

    assert "aws_nat_gateway_egress" in pids
    assert "aws_s3_internet_egress" in pids
    assert "aws_missing_s3_vpc_gateway_endpoint" in pids
    assert "aws_cross_az_transfer" in pids
    assert "gcp_gcs_egress" in pids
    assert "azure_blob_egress" in pids
    assert "openai_uncached_sync_inference" in pids
    assert "anthropic_missing_prompt_cache" in pids
    assert "gemini_missing_context_cache" in pids
    assert "aws_bedrock_uncached_inference" in pids
    assert "long_context_200k_cliff_risk" in pids
    assert "cache_busting_volatile_system_prompt" in pids

    assert not any("node_modules" in f for f in files)
    assert "app/binary.py" not in files


def test_billing_csv_parser(sample_billing_csv: Path) -> None:
    summary = parse_billing_csv(sample_billing_csv)
    assert summary["rows_parsed"] == 4
    assert summary["total_monthly_usd"] == 13150.0
    assert summary["egress_monthly_usd"] == 7750.0
    assert summary["inference_monthly_usd"] == 5400.0
    assert summary["estimated_nat_gb"] == 30000
    assert summary["estimated_egress_gb"] == 60000
    assert summary["estimated_cross_az_gb"] == 50000
    assert summary["estimated_input_mtokens"] == 900
    assert summary["estimated_output_mtokens"] == 180


def test_cli_all_five_subcommands_end_to_end(
    sample_repo: Path,
    sample_billing_csv: Path,
    tmp_cartridge: Path,
    tmp_path: Path,
    capsys: Any,
) -> None:
    cert_dir = tmp_path / "scan_cert"
    report_json = tmp_path / "scan_report.json"

    # 1. rulegen scan (with real billing CSV, cartridge, JSON report, and real Lean cert)
    rc_scan = cli_main(
        [
            "scan",
            str(sample_repo),
            "--billing-csv",
            str(sample_billing_csv),
            "--cartridge",
            str(tmp_cartridge),
            "--emit-cert",
            str(cert_dir),
            "--json-out",
            str(report_json),
            "--workload-preset",
            "growth",
        ]
    )
    assert rc_scan == 0
    assert report_json.is_file()
    assert (cert_dir / "certificate.lean").is_file()
    report_data = json.loads(report_json.read_text(encoding="utf-8"))
    assert report_data["alper_gap_detected"] is True
    assert report_data["lean_audit"]["passed"] is True
    assert report_data["savings_pct"] >= 65.0

    # 2. rulegen verify (valid PASS + poisoned sorry FAIL)
    rc_verify_ok = cli_main(["verify", str(cert_dir / "certificate.lean")])
    assert rc_verify_ok == 0

    poisoned = tmp_path / "bad.lean"
    poisoned.write_text("theorem cheat : 1 = 2 := by sorry\n", encoding="utf-8")
    rc_verify_bad = cli_main(["verify", str(poisoned)])
    assert rc_verify_bad == 1

    # 3. rulegen validate-cartridge (real Lean audit)
    rc_val = cli_main(["validate-cartridge", str(tmp_cartridge)])
    assert rc_val == 0

    # 4. rulegen interpolate
    interp_dir = tmp_path / "interp_out"
    rc_interp = cli_main(
        ["interpolate", "--scenario", "long_context_egress_deadlock", "--out-dir", str(interp_dir)]
    )
    assert rc_interp == 0
    assert (interp_dir / "probe_deadlock.lean").is_file()
    assert (interp_dir / "certificate_interpolated.lean").is_file()
    assert (interp_dir / "interpolation_report.json").is_file()

    # 5. rulegen certify (with real local HTTP gateway server verifying POST /v1/checkout)
    received: list[dict[str, Any]] = []

    class _GatewayHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            received.append({"path": self.path, "body": body})
            resp = json.dumps({"checkout_url": "https://checkout.creem.io/test_session"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), _GatewayHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        certify_dir = tmp_path / "certified_bundle"
        rc_cert = cli_main(
            [
                "certify",
                str(report_json),
                "--cartridge",
                str(tmp_cartridge),
                "--out-dir",
                str(certify_dir),
                "--gateway-url",
                f"http://127.0.0.1:{port}",
            ]
        )
        assert rc_cert == 0
        assert (certify_dir / "certificate.lean").is_file()
        bundle = json.loads((certify_dir / "certification_bundle.json").read_text(encoding="utf-8"))
        assert bundle["lean_audit"]["passed"] is True
        assert bundle["gateway_checkout"]["status"] == 200
        assert len(received) == 1
        assert received[0]["path"] == "/v1/checkout"
        assert received[0]["body"]["lean_cert_sha256"] == bundle["lean_cert_sha256"]
        assert received[0]["body"]["cartridge_id"] == "test-ai-cloud-arteries"
        assert received[0]["body"]["author_id"] == "rulegen-core"
    finally:
        server.shutdown()
        server.server_close()
