"""Tests for Lean 4 certificate emission and strict FormalGen-style #print axioms kernel audit."""

from __future__ import annotations

from pathlib import Path

from rulegen.cartridge import find_optimal_chains, load_cartridge
from rulegen.lean_emit import (
    ALLOWED_AXIOMS,
    audit_certificate,
    emit_certificate,
    extract_declarations,
)
from rulegen.schema import WorkloadProfile


def test_extract_declarations_handles_namespaces_and_comments() -> None:
    src = """
/- block comment with theorem fake_comment : True := trivial -/
-- line comment def ignored_decl := 1
namespace Outer.Inner
def helper (x : Nat) : Nat := x + 1
theorem main_thm : helper 1 = 2 := rfl
end Outer.Inner
lemma top_lem : 2 + 2 = 4 := rfl
"""
    decls = extract_declarations(src)
    assert decls == ["Outer.Inner.helper", "Outer.Inner.main_thm", "top_lem"]


def test_emit_and_audit_real_lean_certificate(tmp_cartridge: Path, tmp_path: Path) -> None:
    loaded = load_cartridge(tmp_cartridge)
    wl = WorkloadProfile.from_preset("growth")
    top_chain = find_optimal_chains(loaded, wl, max_hops=5, top_k=1)[0]
    rules = [loaded.rules_by_id[mid] for mid in top_chain.morph_ids]

    cert_src = emit_certificate(rules, top_chain, title="Real Pytest Chain Certificate")
    cert_file = tmp_path / "certificate.lean"
    cert_file.write_text(cert_src, encoding="utf-8")

    result = audit_certificate(cert_file)
    assert result.passed is True, f"Lean audit failed: {result.stderr}\n{result.stdout}"
    assert result.returncode == 0
    assert result.forbidden_tokens_found == []
    assert result.disallowed_axioms == {}
    assert result.missing_declarations == []
    assert "RuleGenCert.cert_savings_guarantee" in result.declarations
    assert "RuleGenCert.cert_cross_artery_tos_compliant" in result.declarations
    assert "RuleGenCert.cert_dynamic_cache_ttl_warm" in result.declarations

    for decl, axioms in result.axioms_by_decl.items():
        assert set(axioms) <= ALLOWED_AXIOMS, f"{decl} used disallowed axioms: {axioms}"
        assert "sorryAx" not in axioms


def test_audit_rejects_poisoned_sorry_certificate(tmp_path: Path) -> None:
    poisoned = tmp_path / "poisoned_sorry.lean"
    poisoned.write_text(
        """namespace Poisoned
theorem bogus_savings : 999999 ≤ 1 := by
  sorry
end Poisoned
""",
        encoding="utf-8",
    )
    res = audit_certificate(poisoned)
    assert res.passed is False
    assert "sorry" in res.forbidden_tokens_found


def test_audit_rejects_custom_axiom_and_native_decide(tmp_path: Path) -> None:
    ax_file = tmp_path / "poisoned_axiom.lean"
    ax_file.write_text(
        """axiom cheating_postulate : 1 = 2
theorem derived : 1 = 2 := cheating_postulate
""",
        encoding="utf-8",
    )
    res_ax = audit_certificate(ax_file)
    assert res_ax.passed is False
    assert "axiom" in res_ax.forbidden_tokens_found

    nd_file = tmp_path / "poisoned_native.lean"
    nd_file.write_text(
        """theorem nd_thm : 1 + 1 = 2 := by native_decide
""",
        encoding="utf-8",
    )
    res_nd = audit_certificate(nd_file)
    assert res_nd.passed is False
    assert "native_decide" in res_nd.forbidden_tokens_found
