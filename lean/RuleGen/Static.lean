/-
RuleGen.Static
Pure Lean 4 parameter-indexed categorical family core (zero Mathlib dependency).
Derived from Apache 2.0 `lamm-mit/FormalGen` (`FormalGen/lean/Static.lean`),
extended with parameter-indexed compliance and cost admissibility fibers.
-/

namespace RuleGen

/-- Parameter-indexed family of admissible state sets (discrete functor `P → Type`). -/
abbrev StaticFamily (P : Type) := P → Type

/-- Fiberwise morphism (natural transformation) between parameter-indexed families. -/
structure StaticHom {P : Type} (A B : StaticFamily P) where
  app : ∀ p : P, A p → B p

namespace StaticHom

@[ext]
theorem ext {P : Type} {A B : StaticFamily P} {f g : StaticHom A B}
    (h : ∀ p x, f.app p x = g.app p x) : f = g := by
  cases f
  cases g
  congr
  funext p x
  exact h p x

/-- Identity fiberwise morphism. -/
def id {P : Type} (A : StaticFamily P) : StaticHom A A :=
  ⟨fun _ x => x⟩

/-- Sequential composition of fiberwise morphisms. -/
def comp {P : Type} {A B C : StaticFamily P}
    (f : StaticHom A B) (g : StaticHom B C) : StaticHom A C :=
  ⟨fun p x => g.app p (f.app p x)⟩

theorem id_comp {P : Type} {A B : StaticFamily P} (f : StaticHom A B) :
    comp (id A) f = f := rfl

theorem comp_id {P : Type} {A B : StaticFamily P} (f : StaticHom A B) :
    comp f (id B) = f := rfl

theorem comp_assoc {P : Type} {A B C D : StaticFamily P}
    (f : StaticHom A B) (g : StaticHom B C) (h : StaticHom C D) :
    comp (comp f g) h = comp f (comp g h) := rfl

end StaticHom

namespace StaticFamily

/-- Lift an indexed family of types into `StaticFamily P`. -/
def ofFamily {P : Type} (A : P → Type) : StaticFamily P := A

/-- Lift a parameter-indexed family of functions into a morphism of `StaticFamily P`. -/
def ofMap {P : Type} {A B : P → Type} (f : ∀ p, A p → B p) :
    StaticHom (ofFamily A) (ofFamily B) :=
  ⟨f⟩

theorem ofMap_id {P : Type} (A : P → Type) :
    ofMap (fun _ (x : A _) => x) = StaticHom.id (ofFamily A) := rfl

theorem ofMap_comp {P : Type} {A B C : P → Type}
    (f : ∀ p, A p → B p) (g : ∀ p, B p → C p) :
    ofMap (fun p => g p ∘ f p) = StaticHom.comp (ofMap f) (ofMap g) := rfl

theorem ofMap_eq {P : Type} {A B : P → Type} {f g : ∀ p, A p → B p}
    (h : ∀ p x, f p x = g p x) : ofMap f = ofMap g :=
  StaticHom.ext h

/-- Pointwise monoidal product retaining one shared parameter value. -/
def product {P : Type} (A B : StaticFamily P) : StaticFamily P :=
  fun p => A p × B p

theorem product_fiber {P : Type} (A B : P → Type) (p : P) :
    product (ofFamily A) (ofFamily B) p = (A p × B p) := rfl

/-- Monoidal tensor on fiberwise morphisms. -/
def productMap {P : Type} {A B C D : StaticFamily P}
    (f : StaticHom A B) (g : StaticHom C D) :
    StaticHom (product A C) (product B D) :=
  ⟨fun p xy => (f.app p xy.1, g.app p xy.2)⟩

theorem productMap_id {P : Type} (A B : StaticFamily P) :
    productMap (StaticHom.id A) (StaticHom.id B) = StaticHom.id (product A B) := rfl

theorem productMap_interchange {P : Type} {A B C D E F : StaticFamily P}
    (f : StaticHom A B) (g : StaticHom C D)
    (h : StaticHom B E) (k : StaticHom D F) :
    StaticHom.comp (productMap f g) (productMap h k) =
      productMap (StaticHom.comp f h) (StaticHom.comp g k) := rfl

/-- Diagonal copy morphism on a parameter-indexed family. -/
def copy {P : Type} (A : P → Type) :
    StaticHom (ofFamily A) (product (ofFamily A) (ofFamily A)) :=
  ofMap fun _ x => (x, x)

/-- Terminal discard morphism into the unit family. -/
def discard {P : Type} (A : P → Type) :
    StaticHom (ofFamily A) (ofFamily (fun _ => PUnit)) :=
  ofMap fun _ _ => PUnit.unit

/-- Monoidal associator isomorphism `((A ⊗ B) ⊗ C) ⟶ (A ⊗ (B ⊗ C))`. -/
def associator {P : Type} (A B C : StaticFamily P) :
    StaticHom (product (product A B) C) (product A (product B C)) :=
  ⟨fun _ x => (x.1.1, (x.1.2, x.2))⟩

/-- Inverse monoidal associator `(A ⊗ (B ⊗ C)) ⟶ ((A ⊗ B) ⊗ C)`. -/
def associatorInv {P : Type} (A B C : StaticFamily P) :
    StaticHom (product A (product B C)) (product (product A B) C) :=
  ⟨fun _ x => ((x.1, x.2.1), x.2.2)⟩

theorem associator_left_inv {P : Type} (A B C : StaticFamily P) :
    StaticHom.comp (associator A B C) (associatorInv A B C) =
      StaticHom.id (product (product A B) C) := rfl

theorem associator_right_inv {P : Type} (A B C : StaticFamily P) :
    StaticHom.comp (associatorInv A B C) (associator A B C) =
      StaticHom.id (product A (product B C)) := rfl

/-- Symmetric monoidal braiding `(A ⊗ B) ⟶ (B ⊗ A)`. -/
def braiding {P : Type} (A B : StaticFamily P) :
    StaticHom (product A B) (product B A) :=
  ⟨fun _ xy => (xy.2, xy.1)⟩

theorem braiding_involutive {P : Type} (A B : StaticFamily P) :
    StaticHom.comp (braiding A B) (braiding B A) =
      StaticHom.id (product A B) := rfl

/-! ### Parameter-Indexed Compliance & Cost Admissibility Fibers -/

/-- Parameter-indexed compliance sub-fiber: states satisfying policy predicate `compliant p x`. -/
def AdmissibleFiber {P : Type} (A : StaticFamily P)
    (compliant : ∀ p, A p → Prop) : StaticFamily P :=
  fun p => { x : A p // compliant p x }

/-- Parameter-indexed compliance + budget sub-fiber: states both compliant and within `budget p`. -/
def CostAdmissibleFiber {P : Type} (A : StaticFamily P)
    (cost : ∀ p, A p → Nat) (budget : P → Nat)
    (compliant : ∀ p, A p → Prop) : StaticFamily P :=
  fun p => { x : A p // compliant p x ∧ cost p x ≤ budget p }

/-- Lift a fiberwise transformation that preserves compliance and never increases cost
    into a morphism between `CostAdmissibleFiber`s. -/
def liftAdmissible {P : Type} {A B : StaticFamily P}
    {costA : ∀ p, A p → Nat} {costB : ∀ p, B p → Nat}
    {budget : P → Nat}
    {compA : ∀ p, A p → Prop} {compB : ∀ p, B p → Prop}
    (f : StaticHom A B)
    (h_comp : ∀ p x, compA p x → compB p (f.app p x))
    (h_cost : ∀ p x, compA p x → costB p (f.app p x) ≤ costA p x) :
    StaticHom (CostAdmissibleFiber A costA budget compA)
              (CostAdmissibleFiber B costB budget compB) :=
  ⟨fun p ⟨x, hxComp, hxCost⟩ =>
    ⟨f.app p x, h_comp p x hxComp, Nat.le_trans (h_cost p x hxComp) hxCost⟩⟩

theorem liftAdmissible_id {P : Type} {A : StaticFamily P}
    {costA : ∀ p, A p → Nat} {budget : P → Nat} {compA : ∀ p, A p → Prop} :
    liftAdmissible (costA := costA) (costB := costA) (budget := budget)
      (compA := compA) (compB := compA)
      (StaticHom.id A) (fun _ _ h => h) (fun _ _ _ => Nat.le_refl _) =
      StaticHom.id (CostAdmissibleFiber A costA budget compA) := rfl

theorem liftAdmissible_comp {P : Type} {A B C : StaticFamily P}
    {costA : ∀ p, A p → Nat} {costB : ∀ p, B p → Nat} {costC : ∀ p, C p → Nat}
    {budget : P → Nat}
    {compA : ∀ p, A p → Prop} {compB : ∀ p, B p → Prop} {compC : ∀ p, C p → Prop}
    (f : StaticHom A B) (g : StaticHom B C)
    (hf_comp : ∀ p x, compA p x → compB p (f.app p x))
    (hf_cost : ∀ p x, compA p x → costB p (f.app p x) ≤ costA p x)
    (hg_comp : ∀ p y, compB p y → compC p (g.app p y))
    (hg_cost : ∀ p y, compB p y → costC p (g.app p y) ≤ costB p y) :
    StaticHom.comp
        (liftAdmissible (budget := budget) f hf_comp hf_cost)
        (liftAdmissible (budget := budget) g hg_comp hg_cost) =
      liftAdmissible (budget := budget) (StaticHom.comp f g)
        (fun p x hx => hg_comp p (f.app p x) (hf_comp p x hx))
        (fun p x hx => Nat.le_trans (hg_cost p (f.app p x) (hf_comp p x hx)) (hf_cost p x hx)) := rfl

theorem liftAdmissible_preserves_budget {P : Type} {A B : StaticFamily P}
    {costA : ∀ p, A p → Nat} {costB : ∀ p, B p → Nat}
    {budget : P → Nat}
    {compA : ∀ p, A p → Prop} {compB : ∀ p, B p → Prop}
    (f : StaticHom A B)
    (h_comp : ∀ p x, compA p x → compB p (f.app p x))
    (h_cost : ∀ p x, compA p x → costB p (f.app p x) ≤ costA p x)
    (p : P) (x : CostAdmissibleFiber A costA budget compA p) :
    compB p ((liftAdmissible (budget := budget) f h_comp h_cost).app p x).val ∧
      costB p ((liftAdmissible (budget := budget) f h_comp h_cost).app p x).val ≤ budget p :=
  ((liftAdmissible (budget := budget) f h_comp h_cost).app p x).property

end StaticFamily
end RuleGen
