import LeanVM.Guest.BlobEncoding
open LeanVM.Prover LeanVM.Parameters LeanVM.Protocol.Whir.Fast
def show' (xs : List K) : String := ", ".intercalate (xs.map fun k ↦ toString k.lane.toNat)
def rnd (seed n : Nat) : List K := (List.range n).map fun i ↦ K.ofBits ((0x9E3779B97F4A7C15 * (seed * 1000 + i + 1)) ^^^ (0xF39CC0605CEDC835 * (i * i + 7 * seed + 3)))
def main : IO Unit := do
  for d in [13, 14] do
    let rows := (List.range d).flatMap fun c ↦ (List.range (d - c)).map fun j ↦ (hatTable.getD c #[]).getD (c + j) 0
    IO.println s!"TABLE {d} {show' rows}"
  let a := rnd 1 8; let b := rnd 2 8
  let out := fun y : List K ↦ (evalOn hatTable 3 1 (interp 3 y.toArray)).toList
  let mix := fun x y : List K ↦ (x.zip y).flatMap fun p ↦ [p.1, p.2]
  IO.println s!"IN {show' (mix a b)}"
  IO.println s!"COEFF {show' (mix (interp 3 a.toArray).toList (interp 3 b.toArray).toList)}"
  IO.println s!"OUT {show' (mix (out a) (out b))}"
