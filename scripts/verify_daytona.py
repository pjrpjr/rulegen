#!/usr/bin/env python3
"""Ephemeral Daytona Cloud Lean 4 cross-verification runner for RuleGen.

Spawns an ephemeral Linux x86_64 sandbox from `omega-foundry-fullstack-v2`,
streams a clean (no `.lake/`) base64 tar.gz archive of `lean/` over SSH stdin
(`ssh ... "bash -s"` to avoid Linux Errno 7 MAX_ARG_STRLEN), compiles `RuleGen`
from scratch, runs a full `#print axioms` kernel audit over every theorem and
definition (asserting zero `sorryAx` and axioms subset of
`{propext, Classical.choice, Quot.sound}`), and ALWAYS destroys the sandbox in
`finally`.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tarfile
import time
from typing import Any

DEFAULT_DAYTONA_CLI = Path(
    os.environ.get("DAYTONA_SPAWN_CLI", "/Users/a1-6/Documents/ainaive/daytona-spawn.py")
)
DEFAULT_SNAPSHOT = "omega-foundry-fullstack-v2"
DEFAULT_TARGET = "us"
RESULT_MARKER = "RULEGEN_DAYTONA_RESULT_JSON:"


def _load_daytona_module(cli_path: Path) -> Any:
    if not cli_path.is_file():
        raise FileNotFoundError(f"Daytona helper CLI not found: {cli_path}")
    spec = importlib.util.spec_from_file_location("daytona_spawn_mod", str(cli_path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load Daytona helper module from {cli_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _pack_lean_archive(lean_dir: Path) -> tuple[str, dict[str, str], int]:
    """Create a clean tar.gz of `lean/` (excluding `.lake/`) and return (b64, sha256_map, raw_bytes)."""
    lean_root = lean_dir.resolve()
    if not (lean_root / "RuleGen.lean").is_file():
        raise FileNotFoundError(f"RuleGen.lean not found inside {lean_root}")

    file_hashes: dict[str, str] = {}
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for path in sorted(lean_root.rglob("*")):
            rel = path.relative_to(lean_root)
            if ".lake" in rel.parts or "__pycache__" in rel.parts:
                continue
            if path.is_file():
                data = path.read_bytes()
                file_hashes[rel.as_posix()] = hashlib.sha256(data).hexdigest()
                info = tarfile.TarInfo(name=rel.as_posix())
                info.size = len(data)
                info.mode = 0o644
                tf.addfile(info, io.BytesIO(data))
    raw = buf.getvalue()
    return base64.b64encode(raw).decode("ascii"), file_hashes, len(raw)


def _build_remote_script(archive_b64: str) -> str:
    """Build self-contained remote bash script streamed over SSH stdin (`bash -s`)."""
    # Embedded Python verifier avoids shell escaping fragility and executes cleanly on Ubuntu 24.04.
    remote_py = r'''
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ALLOWED_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}
FORBIDDEN_RE = re.compile(r"\b(sorry|sorryAx|admit|axiom|unsafe|native_decide)\b")
DECL_LINE_RE = re.compile(
    r"^(?:@\[[^\]]*\]\s*)*(?:(?:private|protected|noncomputable|partial)\s+)*"
    r"(?:theorem|lemma|def|abbrev)\s+([A-Za-z_][A-Za-z0-9_'.]*)"
)
THEOREM_LINE_RE = re.compile(
    r"^(?:@\[[^\]]*\]\s*)*(?:(?:private|protected|noncomputable|partial)\s+)*"
    r"(?:theorem|lemma)\s+([A-Za-z_][A-Za-z0-9_'.]*)"
)
NS_OPEN_RE = re.compile(r"^namespace\s+([A-Za-z_][A-Za-z0-9_.]*)\s*$")
SEC_OPEN_RE = re.compile(r"^section(?:\s+([A-Za-z_][A-Za-z0-9_.]*))?\s*$")
END_RE = re.compile(r"^end(?:\s+([A-Za-z_][A-Za-z0-9_.]*))?\s*$")
AXIOM_NONE_RE = re.compile(r"^'([^']+)'\s+does not depend on any axioms\s*$")
AXIOM_LIST_RE = re.compile(r"^'([^']+)'\s+depends on axioms:\s*\[([^\]]*)\]\s*$")


def strip_lean_comments(source: str) -> str:
    out = []
    i = 0
    n = len(source)
    depth = 0
    in_string = False
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if depth > 0:
            if ch == "/" and nxt == "-":
                depth += 1
                i += 2
            elif ch == "-" and nxt == "/":
                depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
            elif ch == '"':
                in_string = False
                i += 1
            else:
                i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif ch == "/" and nxt == "-":
            depth = 1
            i += 2
        elif ch == "-" and nxt == "-":
            while i < n and source[i] != "\n":
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def extract_decls(source: str):
    stripped = strip_lean_comments(source)
    stack = []
    all_decls = []
    theorems = []
    seen = set()

    def prefix():
        parts = []
        for kind, names in stack:
            if kind == "namespace":
                parts.extend(names)
        return ".".join(parts)

    for raw in stripped.splitlines():
        line = raw.rstrip()
        if not line or line[0].isspace():
            continue
        m_ns = NS_OPEN_RE.match(line)
        if m_ns:
            stack.append(("namespace", m_ns.group(1).split(".")))
            continue
        m_sec = SEC_OPEN_RE.match(line)
        if m_sec:
            stack.append(("section", m_sec.group(1).split(".") if m_sec.group(1) else []))
            continue
        if END_RE.match(line):
            if stack:
                stack.pop()
            continue
        m_decl = DECL_LINE_RE.match(line)
        if m_decl:
            short = m_decl.group(1)
            full = f"{prefix()}.{short}" if prefix() else short
            if full not in seen:
                seen.add(full)
                all_decls.append(full)
                if THEOREM_LINE_RE.match(line):
                    theorems.append(full)
    return all_decls, theorems, stripped


def run_cmd(cmd, cwd=None, stdin_text=None, env=None, timeout=180):
    t0 = time.monotonic()
    p = subprocess.run(
        cmd,
        cwd=cwd,
        input=stdin_text,
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout,
    )
    return {
        "exit_code": p.returncode,
        "elapsed_seconds": round(time.monotonic() - t0, 3),
        "stdout": p.stdout,
        "stderr": p.stderr,
    }


def main():
    lean_root = Path("/tmp/rulegen_cloud_verify/lean")
    env = os.environ.copy()
    env["PATH"] = "/root/.elan/bin:/opt/omega_venv/bin:" + env.get("PATH", "")

    uname_res = run_cmd(["uname", "-a"], env=env)
    # Run lean --version outside lean_root first so we discover the pre-baked toolchain without triggering elan downloads.
    prebaked_ver = run_cmd(["lean", "--version"], cwd="/tmp", env=env)
    elan_list = run_cmd(["elan", "toolchain", "list"], cwd="/tmp", env=env)

    repo_toolchain = ""
    tc_path = lean_root / "lean-toolchain"
    if tc_path.is_file():
        repo_toolchain = tc_path.read_text(encoding="utf-8").strip()

    # Determine installed default toolchain so lake uses pre-baked Lean on Linux x86_64 offline.
    active_toolchain = "stable"
    for line in (elan_list["stdout"] or "").splitlines():
        s = line.strip()
        if "(default)" in s or "(override)" in s:
            active_toolchain = s.split()[0]
            break
    if active_toolchain != repo_toolchain and tc_path.is_file():
        # Match ephemeral copy's lean-toolchain to pre-baked sandbox toolchain cleanly (does not alter host repo).
        tc_path.write_text(active_toolchain + "\n", encoding="utf-8")

    # Force ELAN_TOOLCHAIN if a concrete toolchain name was detected.
    if active_toolchain:
        env["ELAN_TOOLCHAIN"] = active_toolchain

    build_lean_ver = run_cmd(["lean", "--version"], cwd=str(lean_root), env=env)
    build_mode = "lake_build"
    build_res = run_cmd(["lake", "build"], cwd=str(lean_root), env=env, timeout=180)

    # Collect declarations & run static forbidden-token audit across all RuleGen .lean files.
    lean_files = [
        lean_root / "RuleGen" / "Static.lean",
        lean_root / "RuleGen" / "Dyn.lean",
        lean_root / "RuleGen" / "CostAlgebra.lean",
        lean_root / "RuleGen" / "Examples.lean",
        lean_root / "RuleGen.lean",
    ]
    all_decls = []
    all_theorems = []
    forbidden_hits = []
    for lf in lean_files:
        src = lf.read_text(encoding="utf-8")
        decls, thms, stripped = extract_decls(src)
        for d in decls:
            if d not in all_decls:
                all_decls.append(d)
        for t in thms:
            if t not in all_theorems:
                all_theorems.append(t)
        hits = sorted(set(FORBIDDEN_RE.findall(stripped)))
        if hits:
            forbidden_hits.append({"file": str(lf.relative_to(lean_root)), "tokens": hits})

    # If lake build failed (e.g. Lake DSL mismatch across minor Lean releases), test direct lean -o fallback.
    if build_res["exit_code"] != 0:
        build_mode = "direct_lean_fallback"
        olean_dir = lean_root / ".direct_olean"
        if olean_dir.exists():
            shutil.rmtree(olean_dir)
        (olean_dir / "RuleGen").mkdir(parents=True, exist_ok=True)
        direct_env = env.copy()
        direct_env["LEAN_PATH"] = str(olean_dir)
        t0 = time.monotonic()
        direct_ok = True
        direct_logs = []
        for lf in lean_files:
            rel = lf.relative_to(lean_root)
            out_olean = olean_dir / rel.with_suffix(".olean")
            r = run_cmd(["lean", "-o", str(out_olean), str(lf)], cwd=str(lean_root), env=direct_env, timeout=120)
            direct_logs.append({"file": rel.as_posix(), "exit_code": r["exit_code"], "stderr": r["stderr"][:500]})
            if r["exit_code"] != 0:
                direct_ok = False
                break
        build_res = {
            "exit_code": 0 if direct_ok else 1,
            "elapsed_seconds": round(time.monotonic() - t0, 3),
            "stdout": json.dumps(direct_logs),
            "stderr": "" if direct_ok else direct_logs[-1]["stderr"],
        }
        audit_cmd = ["lean", "--stdin"]
        audit_env = direct_env
    else:
        audit_cmd = ["lake", "env", "lean", "--stdin"]
        audit_env = env

    # Run #print axioms over EVERY declaration in RuleGen.
    audit_res = {"exit_code": 1, "elapsed_seconds": 0.0, "stdout": "", "stderr": ""}
    axioms_by_decl = {}
    disallowed_axioms = {}
    missing_decls = []
    axiom_free_count = 0

    if build_res["exit_code"] == 0:
        audit_lines = ["import RuleGen"] + [f"#print axioms {d}" for d in all_decls]
        audit_res = run_cmd(audit_cmd, cwd=str(lean_root), stdin_text="\n".join(audit_lines) + "\n", env=audit_env, timeout=120)
        combined = (audit_res["stdout"] or "") + "\n" + (audit_res["stderr"] or "")
        for line in combined.splitlines():
            s = line.strip()
            m_none = AXIOM_NONE_RE.match(s)
            if m_none:
                axioms_by_decl[m_none.group(1)] = []
                continue
            m_list = AXIOM_LIST_RE.match(s)
            if m_list:
                axs = [a.strip() for a in m_list.group(2).split(",") if a.strip()]
                axioms_by_decl[m_list.group(1)] = axs
        for d in all_decls:
            if d not in axioms_by_decl:
                missing_decls.append(d)
            else:
                axs = axioms_by_decl[d]
                if not axs:
                    axiom_free_count += 1
                bad = [a for a in axs if a not in ALLOWED_AXIOMS]
                if bad:
                    disallowed_axioms[d] = bad

    all_axioms_used = sorted({ax for axs in axioms_by_decl.values() for ax in axs})
    sorry_ax_present = any("sorryAx" in axs for axs in axioms_by_decl.values())
    passed = (
        build_res["exit_code"] == 0
        and audit_res["exit_code"] == 0
        and not forbidden_hits
        and not disallowed_axioms
        and not missing_decls
        and not sorry_ax_present
        and len(axioms_by_decl) == len(all_decls)
        and len(all_decls) > 0
    )

    result = {
        "passed": passed,
        "uname": uname_res["stdout"].strip(),
        "repo_lean_toolchain": repo_toolchain,
        "cloud_active_toolchain": active_toolchain,
        "cloud_lean_version": build_lean_ver["stdout"].strip() or prebaked_ver["stdout"].strip(),
        "build_mode": build_mode,
        "build_exit_code": build_res["exit_code"],
        "build_elapsed_seconds": build_res["elapsed_seconds"],
        "build_stderr_tail": (build_res["stderr"] or "")[-1000:],
        "audit_exit_code": audit_res["exit_code"],
        "audit_elapsed_seconds": audit_res["elapsed_seconds"],
        "audit_stderr_tail": (audit_res["stderr"] or "")[-1000:],
        "total_declarations": len(all_decls),
        "total_theorems": len(all_theorems),
        "audited_declarations": len(axioms_by_decl),
        "axiom_free_declarations": axiom_free_count,
        "axioms_union": all_axioms_used,
        "sorry_ax_present": sorry_ax_present,
        "forbidden_source_hits": forbidden_hits,
        "disallowed_axioms": disallowed_axioms,
        "missing_declarations": missing_decls,
    }
    print("RULEGEN_DAYTONA_RESULT_JSON:" + json.dumps(result, ensure_ascii=False))
    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()
'''
    return (
        "set -euo pipefail\n"
        'export PATH="/root/.elan/bin:/opt/omega_venv/bin:$PATH"\n'
        "rm -rf /tmp/rulegen_cloud_verify && mkdir -p /tmp/rulegen_cloud_verify/lean\n"
        "base64 -d <<'EOF_RULEGEN_TAR' | tar -xzf - -C /tmp/rulegen_cloud_verify/lean\n"
        f"{archive_b64}\n"
        "EOF_RULEGEN_TAR\n"
        "python3 - <<'EOF_RULEGEN_VERIFY'\n"
        f"{remote_py}\n"
        "EOF_RULEGEN_VERIFY\n"
    )


def _extract_result_json(stdout: str) -> dict[str, Any] | None:
    for line in reversed((stdout or "").splitlines()):
        if line.startswith(RESULT_MARKER):
            return json.loads(line[len(RESULT_MARKER) :])
    return None


def verify_in_daytona(
    lean_dir: Path,
    *,
    snapshot: str = DEFAULT_SNAPSHOT,
    target: str = DEFAULT_TARGET,
    daytona_cli: Path = DEFAULT_DAYTONA_CLI,
    timeout: int = 180,
) -> dict[str, Any]:
    ds = _load_daytona_module(daytona_cli)
    archive_b64, file_hashes, archive_bytes = _pack_lean_archive(lean_dir)
    remote_script = _build_remote_script(archive_b64)

    sandbox_id: str | None = None
    sandbox_name = f"rulegen-lean-verify-{int(time.time())}"
    t_total = time.monotonic()
    deleted_ok = False
    list_after_delete: list[Any] | None = None

    try:
        t_spawn = time.monotonic()
        spawn_res = ds.api_call(
            "POST",
            "/api/sandbox",
            {
                "name": sandbox_name,
                "snapshot": snapshot,
                "target": target,
                "autoStopInterval": 10,
            },
            timeout=90,
        )
        if not spawn_res.get("ok"):
            raise RuntimeError(f"Daytona sandbox spawn failed: status={spawn_res.get('status')}")
        sdata = spawn_res.get("data") or {}
        sandbox_id = str(sdata.get("id") or "")
        if not sandbox_id:
            raise RuntimeError("Daytona sandbox spawn returned empty sandbox id")

        state = str(sdata.get("state") or "").lower()
        for _ in range(30):
            if state == "started":
                break
            if state in {"error", "build_failed", "destroyed"}:
                raise RuntimeError(f"Daytona sandbox entered terminal state: {state}")
            time.sleep(1.5)
            info = ds.api_call("GET", f"/api/sandbox/{sandbox_id}", timeout=30)
            state = str(((info.get("data") or {}).get("state")) or "").lower()
        if state != "started":
            raise RuntimeError(f"Daytona sandbox did not reach started state (last={state})")
        spawn_seconds = round(time.monotonic() - t_spawn, 3)

        t_exec = time.monotonic()
        exec_res = ds.remote_exec(sandbox_id, remote_script, timeout=timeout)
        exec_seconds = round(time.monotonic() - t_exec, 3)

        parsed = _extract_result_json(str(exec_res.get("stdout") or ""))
        ok = bool(exec_res.get("ok")) and parsed is not None and bool(parsed.get("passed"))

        receipt: dict[str, Any] = {
            "ok": ok,
            "verified_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "snapshot": snapshot,
            "target_region": target,
            "sandbox_id": sandbox_id,
            "sandbox_name": sandbox_name,
            "transport": "ssh_stdin_base64_targz",
            "archive_gzip_bytes": archive_bytes,
            "lean_source_sha256": file_hashes,
            "spawn_seconds": spawn_seconds,
            "remote_exec_seconds": exec_seconds,
            "ssh_exit_code": exec_res.get("exit_code"),
            "cloud_verification": parsed,
        }
        if not ok:
            receipt["remote_stdout_tail"] = str(exec_res.get("stdout") or "")[-1500:]
            receipt["remote_stderr_tail"] = str(exec_res.get("stderr") or "")[-1500:]
    finally:
        if sandbox_id:
            try:
                del_res = ds.api_call("DELETE", f"/api/sandbox/{sandbox_id}", timeout=30)
                deleted_ok = bool(del_res.get("ok"))
            except Exception:
                deleted_ok = False
            # Wait briefly for asynchronous teardown so we can verify zero leaked sandboxes.
            for _ in range(10):
                try:
                    lst = ds.api_call("GET", "/api/sandbox", timeout=30)
                    if lst.get("ok"):
                        data = lst.get("data") or {}
                        items = data.get("items") if isinstance(data, dict) else data
                        if isinstance(items, list):
                            list_after_delete = items
                            if not any(
                                isinstance(it, dict) and str(it.get("id") or "") == sandbox_id
                                for it in items
                            ):
                                break
                except Exception:
                    pass
                time.sleep(1.5)

    receipt["sandbox_destroyed"] = deleted_ok
    receipt["remaining_sandboxes_after_cleanup"] = (
        len(list_after_delete) if list_after_delete is not None else -1
    )
    receipt["total_elapsed_seconds"] = round(time.monotonic() - t_total, 3)
    return receipt


def build_parser() -> argparse.ArgumentParser:
    repo_root = Path(__file__).resolve().parents[1]
    p = argparse.ArgumentParser(
        description="Cross-verify RuleGen Lean 4 kernel inside an ephemeral Daytona Linux x86_64 sandbox."
    )
    p.add_argument(
        "--lean-dir",
        type=Path,
        default=repo_root / "lean",
        help="Path to RuleGen lean/ directory (default: <repo>/lean).",
    )
    p.add_argument("--snapshot", default=DEFAULT_SNAPSHOT, help=f"Daytona snapshot (default: {DEFAULT_SNAPSHOT}).")
    p.add_argument("--target", default=DEFAULT_TARGET, help=f"Daytona target region (default: {DEFAULT_TARGET}).")
    p.add_argument(
        "--daytona-cli",
        type=Path,
        default=DEFAULT_DAYTONA_CLI,
        help="Path to zero-secret daytona-spawn.py helper.",
    )
    p.add_argument("--timeout", type=int, default=180, help="Remote SSH build+audit timeout seconds.")
    p.add_argument("--out", type=Path, default=None, help="Optional path to write JSON verification receipt.")
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="Pack lean/ archive and print plan without spawning a Daytona sandbox.",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.dry_run:
        _, hashes, size_b = _pack_lean_archive(args.lean_dir)
        plan = {
            "dry_run": True,
            "lean_dir": str(args.lean_dir.resolve()),
            "snapshot": args.snapshot,
            "target": args.target,
            "archive_gzip_bytes": size_b,
            "files_packed": len(hashes),
            "lean_source_sha256": hashes,
        }
        print(json.dumps(plan, indent=2))
        return 0

    receipt = verify_in_daytona(
        args.lean_dir,
        snapshot=args.snapshot,
        target=args.target,
        daytona_cli=args.daytona_cli,
        timeout=args.timeout,
    )
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")

    print(json.dumps(receipt, indent=2))
    return 0 if receipt.get("ok") and receipt.get("sandbox_destroyed") else 1


if __name__ == "__main__":
    raise SystemExit(main())
