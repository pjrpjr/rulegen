import Lake
open Lake DSL

package rulegen where
  -- Pure Lean 4 categorical verification kernel for RuleGen (zero Mathlib dependency).

@[default_target]
lean_lib RuleGen where
  -- Exports RuleGen.Static, RuleGen.Dyn, RuleGen.CostAlgebra, RuleGen.Examples
