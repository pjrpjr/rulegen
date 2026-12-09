/-
RuleGen.Dyn
Pure Lean 4 discrete stateful dynamical category (zero Mathlib dependency).
Derived from Apache 2.0 `lamm-mit/FormalGen` (`FormalGen/lean/Dyn.lean`),
specialized to discrete state-transition systems (e.g., Prompt Cache TTL
warm/cold windows, rate-limit buckets, and cumulative micro-dollar billing).
-/

namespace RuleGen

/-- A discrete stateful transition system with externally supplied environment events
    and an admissible state domain predicate `dom`. -/
structure DynObj where
  State : Type
  Env : Type
  step : State → Env → State
  dom : State → Prop := fun _ => True

/-- Iterated `n`-step trajectory of a discrete transition system under an input stream `env`. -/
def DynObj.run (S : DynObj) : Nat → S.State → (Nat → S.Env) → S.State
  | 0, x, _ => x
  | n + 1, x, env => S.step (S.run n x env) (env n)

/-- Parallel monoidal product of two independent discrete transition systems. -/
def DynObj.tensor (S T : DynObj) : DynObj where
  State := S.State × T.State
  Env := S.Env × T.Env
  step := fun x e => (S.step x.1 e.1, T.step x.2 e.2)
  dom := fun x => S.dom x.1 ∧ T.dom x.2

/-- A morphism of discrete transition systems preserving admissible domains
    and commuting with every single-step transition. -/
structure DynMor (S T : DynObj) where
  alpha : S.State → T.State
  alpha_env : S.Env → T.Env
  maps : ∀ x, S.dom x → T.dom (alpha x)
  commutes : ∀ x, S.dom x → ∀ e,
    alpha (S.step x e) = T.step (alpha x) (alpha_env e)

/-- Two dynamic morphisms are equal iff their state and environment maps coincide. -/
@[ext]
theorem DynMor.ext {S T : DynObj} {a b : DynMor S T}
    (ha : a.alpha = b.alpha) (he : a.alpha_env = b.alpha_env) : a = b := by
  cases a with
  | mk aa ae am ac =>
    cases b with
    | mk ba be bm bc =>
      dsimp at ha he
      subst ha
      subst he
      rfl

/-- Identity dynamic morphism. -/
def DynMor.id (S : DynObj) : DynMor S S where
  alpha := fun x => x
  alpha_env := fun e => e
  maps := fun _ hx => hx
  commutes := fun _ _ _ => rfl

/-- Sequential composition of dynamic morphisms (proof reuse across stateful hops). -/
def DynMor.comp {S T U : DynObj} (a : DynMor S T) (b : DynMor T U) : DynMor S U where
  alpha := fun x => b.alpha (a.alpha x)
  alpha_env := fun e => b.alpha_env (a.alpha_env e)
  maps := fun x hx => b.maps (a.alpha x) (a.maps x hx)
  commutes := by
    intro x hx e
    rw [a.commutes x hx e, b.commutes (a.alpha x) (a.maps x hx) (a.alpha_env e)]

/-- Monoidal tensor product of two parallel dynamic morphisms. -/
def DynMor.tensor {S T U V : DynObj} (a : DynMor S T) (b : DynMor U V) :
    DynMor (S.tensor U) (T.tensor V) where
  alpha := fun x => (a.alpha x.1, b.alpha x.2)
  alpha_env := fun e => (a.alpha_env e.1, b.alpha_env e.2)
  maps := fun x hx => ⟨a.maps x.1 hx.1, b.maps x.2 hx.2⟩
  commutes := by
    intro x hx e
    change (a.alpha (S.step x.1 e.1), b.alpha (U.step x.2 e.2)) =
      (T.step (a.alpha x.1) (a.alpha_env e.1), V.step (b.alpha x.2) (b.alpha_env e.2))
    rw [a.commutes x.1 hx.1 e.1, b.commutes x.2 hx.2 e.2]

/-- Tensor of identities equals the identity on the tensor system. -/
theorem DynMor.tensor_id (S T : DynObj) :
    (DynMor.id S).tensor (DynMor.id T) = DynMor.id (S.tensor T) := by
  apply DynMor.ext <;> rfl

/-- Middle-four monoidal interchange law: `(a ⊗ b) ≫ (c ⊗ d) = (a ≫ c) ⊗ (b ≫ d)`. -/
theorem DynMor.interchange {S T U V W X : DynObj}
    (a : DynMor S T) (b : DynMor U V) (c : DynMor T W) (d : DynMor V X) :
    (a.tensor b).comp (c.tensor d) = (a.comp c).tensor (b.comp d) := by
  apply DynMor.ext <;> rfl

/-- Multi-step `n`-step discrete trajectory preservation theorem (proved by induction on `n`).
    Directly transports any `n`-step Prompt Cache TTL / billing trajectory along `a`. -/
theorem DynMor.sim {S T : DynObj} (a : DynMor S T)
    (n : Nat) (x : S.State) (env : Nat → S.Env)
    (hd : ∀ k, k < n → S.dom (S.run k x env)) :
    a.alpha (S.run n x env) = T.run n (a.alpha x) (fun k => a.alpha_env (env k)) := by
  induction n with
  | zero =>
    rfl
  | succ k ih =>
    have hdom_k : S.dom (S.run k x env) := hd k (Nat.lt_succ_self k)
    have hprev : ∀ j, j < k → S.dom (S.run j x env) :=
      fun j hj => hd j (Nat.lt_succ_of_lt hj)
    change a.alpha (S.step (S.run k x env) (env k)) =
      T.step (T.run k (a.alpha x) (fun i => a.alpha_env (env i))) (a.alpha_env (env k))
    rw [a.commutes (S.run k x env) hdom_k (env k), ih hprev]

/-- Multi-step domain preservation along any trajectory transported by `DynMor.sim`. -/
theorem DynMor.sim_dom {S T : DynObj} (a : DynMor S T)
    (n : Nat) (x : S.State) (env : Nat → S.Env)
    (hd : ∀ k, k ≤ n → S.dom (S.run k x env)) :
    T.dom (T.run n (a.alpha x) (fun k => a.alpha_env (env k))) := by
  have hsim := a.sim n x env (fun k hk => hd k (Nat.le_of_lt hk))
  rw [← hsim]
  exact a.maps (S.run n x env) (hd n (Nat.le_refl n))

/-- Left and right identity laws for `DynMor`. -/
theorem dynamic_identity {S T : DynObj} (f : DynMor S T) :
    (DynMor.id S).comp f = f ∧ f.comp (DynMor.id T) = f :=
  ⟨by apply DynMor.ext <;> rfl, by apply DynMor.ext <;> rfl⟩

/-- Associativity law for `DynMor`. -/
theorem dynamic_associative {R S T U : DynObj}
    (f : DynMor R S) (g : DynMor S T) (h : DynMor T U) :
    (f.comp g).comp h = f.comp (g.comp h) := by
  apply DynMor.ext <;> rfl

/-- Bind fiber equality to a factorized pushforward (ported from `FormalGen/lean/Dyn.lean`). -/
theorem reduction_compatible {X Y E V : Type} (β : X → Y)
    (p : X → E → V) (q : Y → E → V) (x x' : X) (e : E)
    (hx : p x e = q (β x) e) (hx' : p x' e = q (β x') e)
    (h : β x = β x') : p x e = p x' e := by
  rw [hx, hx', h]

/-! ### Discrete Prompt Cache TTL Billing Transition System -/

/-- State of a discrete Prompt Cache TTL billing automaton. -/
structure CacheTTLState where
  warm : Bool
  ttlRemainingSec : Nat
  cumulativeCostMicrousd : Nat
  deriving DecidableEq, Repr

/-- Incoming request event: elapsed seconds since prior request and input size in 1K-token units. -/
structure CacheRequestEnv where
  deltaSec : Nat
  tokensK : Nat
  deriving DecidableEq, Repr

/-- Pricing & TTL specification for a vendor's official Prompt Caching tier.
    All rates are exact `Nat` micro-dollars per 1,000 input tokens. -/
structure CachePricingParams where
  ttlSec : Nat
  basePer1KMicrousd : Nat
  writePer1KMicrousd : Nat
  readPer1KMicrousd : Nat
  deriving DecidableEq, Repr

/-- Single-step state transition of an official Prompt Cache TTL automaton:
    - If cache is warm AND `e.deltaSec ≤ p.ttlSec`, request hits the warm cache at `readPer1KMicrousd`
      and refreshes the sliding TTL window back to `p.ttlSec`.
    - Otherwise, request performs a cache write at `writePer1KMicrousd` and warms the cache for `p.ttlSec`. -/
def cacheTTLStep (p : CachePricingParams) (s : CacheTTLState) (e : CacheRequestEnv) : CacheTTLState :=
  if s.warm && decide (e.deltaSec ≤ s.ttlRemainingSec) then
    { warm := true
      ttlRemainingSec := p.ttlSec
      cumulativeCostMicrousd := s.cumulativeCostMicrousd + e.tokensK * p.readPer1KMicrousd }
  else
    { warm := true
      ttlRemainingSec := p.ttlSec
      cumulativeCostMicrousd := s.cumulativeCostMicrousd + e.tokensK * p.writePer1KMicrousd }

/-- Discrete `DynObj` modeling Prompt Cache warm/cold TTL transitions and cumulative micro-dollar cost. -/
def promptCacheDynObj (p : CachePricingParams) : DynObj where
  State := CacheTTLState
  Env := CacheRequestEnv
  step := cacheTTLStep p
  dom := fun s => s.ttlRemainingSec ≤ p.ttlSec

/-- Discrete `DynObj` modeling cold uncached billing (every request pays `basePer1KMicrousd`). -/
def uncachedDynObj (p : CachePricingParams) : DynObj where
  State := Nat
  Env := CacheRequestEnv
  step := fun totalCost e => totalCost + e.tokensK * p.basePer1KMicrousd
  dom := fun _ => True

end RuleGen
