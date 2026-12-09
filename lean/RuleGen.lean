/-
RuleGen
Root module for the pure Lean 4 categorical verification kernel (zero Mathlib).
Re-exports:
  - `RuleGen.Static`      (parameter-indexed families, monoidal structure, admissibility fibers)
  - `RuleGen.Dyn`         (discrete stateful dynamical systems, `DynMor.sim`, Prompt Cache TTL)
  - `RuleGen.CostAlgebra` (micro-dollar cost algebra, residency/ToS invariants, `tensor`, Alper heal)
  - `RuleGen.Examples`    (3 cross-artery chains, 5m TTL trajectory proof, Alper gap-closure proof)
-/

import RuleGen.Static
import RuleGen.Dyn
import RuleGen.CostAlgebra
import RuleGen.Examples

namespace RuleGen

/-- Root kernel self-test verifying that all core modules compose cleanly with zero `sorry`. -/
theorem kernel_self_test :
    (Examples.chain1_aws_anthropic_cross_artery.tosCompliant = true) ∧
    (Examples.chain2_b2_openai_cross_artery.tosCompliant = true) ∧
    (Examples.chain3_gcp_vertex_eu_cross_artery.tosCompliant = true) ∧
    ((Examples.contextCliffGap.heal Examples.mStar_contextChunkAligner).tosCompliant = true) :=
  ⟨Examples.chain1_aws_anthropic_cross_artery.h_tos,
   Examples.chain2_b2_openai_cross_artery.h_tos,
   Examples.chain3_gcp_vertex_eu_cross_artery.h_tos,
   (Examples.contextCliffGap.heal Examples.mStar_contextChunkAligner).h_tos⟩

end RuleGen
