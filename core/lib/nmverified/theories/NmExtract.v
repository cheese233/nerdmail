(** * Extraction driver: Coq model -> OCaml (lib/nmverified_ocaml).

    [Separate Extraction] below writes [NmTime.ml(i)], [NmPerms.ml(i)],
    [NmCert.ml(i)], [NmPad.ml(i)], [NmNonce.ml(i)], [NmMkem.ml(i)] and
    [NmLog.ml(i)].  The Makefile runs it from a scratch directory, copies exactly
    those files into [../nmverified_ocaml], and compiles them with [ocamlc -c] in
    an empty directory: that is the check that the extracted code needs nothing
    beyond the OCaml standard library.  (Coq's extraction also emits a few empty
    or unreferenced modules for the standard library; they are not copied.)

    The extracted code must depend only on the OCaml standard library, so every
    standard-library constant used by the model is mapped explicitly:

    - [nat] -> OCaml [int], via [ExtrOcamlNatInt];
    - [bool] -> [bool], [option] -> [option], [list] -> [list] (built into
      [Extraction]/[ExtrOcamlBasic]);
    - [string] -> OCaml [string], via [ExtrOcamlNativeString] (which also maps
      [String.eqb] to [ (=) ] inline);
    - arithmetic:

        [Nat.add]  = [ + ]        (OCaml integers; same semantics, no overflow
                                   for the lengths in spec §8.1/§8.2)
        [Nat.mul]  = [ * ]
        [Nat.sub]  = truncating subtraction, matching [Nat.sub] on [nat]
        [Nat.div]  = [ / ] guarded on a zero divisor, matching [Nat.div] x 0 = 0
        [Nat.modulo] = [mod] guarded on a zero divisor, matching
                       [Nat.modulo] x 0 = x
        [Nat.leb]  = [ <= ]
        [Nat.ltb]  = [ < ]
        [Nat.min]  = [Stdlib.min]   (P2: block lengths)
        [Nat.max]  = [Stdlib.max]   (P2: the log's recorded maximum)

      these are the only pieces of "trusted extraction" for numbers; the mappings
      and the OCaml arithmetic semantics are documented as part of the trusted
      base in docs/VERIFICATION.md.

    List functions used by the P2 models ([app], [length], [map], [forallb],
    [existsb], [seq]) are mapped to the OCaml standard library so that no
    generated [List] module is needed:

        [app]      = [(@)]
        [length]   = [List.length]
        [map]      = [List.map]
        [forallb]  = [List.for_all]
        [existsb]  = [List.exists]
        [seq]      = [List.init len (fun i -> start + i)]

    [Nat.eqb] is already mapped to [ = ] by [ExtrOcamlNatInt]. *)

Require Import Extraction.
Require Import Coq.extraction.ExtrOcamlNatInt.
Require Import Coq.extraction.ExtrOcamlNativeString.
Require Import NmTime NmPerms NmCert NmPad NmNonce NmMkem NmLog NmSimd NmGen NmLc.

Extract Inlined Constant Nat.add => "( + )".
Extract Inlined Constant Nat.mul => "( * )".
Extract Inlined Constant Nat.sub => "(fun a b -> if b <= a then a - b else 0)".
Extract Inlined Constant PeanoNat.Nat.div => "(fun a b -> if b = 0 then 0 else a / b)".
Extract Inlined Constant PeanoNat.Nat.modulo => "(fun a b -> if b = 0 then a else a mod b)".
Extract Inlined Constant PeanoNat.Nat.leb => "(<=)".
Extract Inlined Constant PeanoNat.Nat.ltb => "(<)".
Extract Inlined Constant PeanoNat.Nat.min => "Stdlib.min".
Extract Inlined Constant PeanoNat.Nat.max => "Stdlib.max".
Extract Inlined Constant implb => "(fun b1 b2 -> if b1 then b2 else true)".
Extract Inlined Constant negb => "not".
Extract Inlined Constant Coq.Init.Datatypes.app => "( @ )".
Extract Inlined Constant Coq.Init.Datatypes.length => "List.length".
Extract Inlined Constant Coq.Init.Datatypes.fst => "fst".
Extract Inlined Constant Coq.Init.Datatypes.snd => "snd".
Extract Inlined Constant Coq.Lists.List.map => "List.map".
Extract Inlined Constant Coq.Lists.List.forallb => "(fun f l -> List.for_all f l)".
Extract Inlined Constant Coq.Lists.List.existsb => "(fun f l -> List.exists f l)".
Extract Inlined Constant Coq.Lists.List.seq => "(fun start len -> List.init len (fun i -> start + i))".

(** * NmSimd: list helpers and 32-bit arithmetic.

    [NmSimd] is the reference model of lib/nmsimd.  It runs on OCaml lists and
    on [nat] lanes, so the list functions it uses are mapped to the OCaml
    standard library here, exactly as the [List] functions of P2 were.  These
    mappings are part of the trusted extraction base (docs/NMSIMD.md §5):
    [List.nth_opt]/[List.concat]/[List.init] implement the same functions as
    Coq's [nth]/[concat]/[repeat]. *)

Extract Inlined Constant Coq.Lists.List.nth =>
  "(fun n l d -> match List.nth_opt l n with Some x -> x | None -> d)".
Extract Inlined Constant Coq.Lists.List.concat => "List.concat".
Extract Inlined Constant Coq.Lists.List.repeat =>
  "(fun a n -> List.init n (fun _ -> a))".
Extract Inlined Constant PeanoNat.Nat.eqb => "(=)".
Extract Inlined Constant Coq.Lists.List.firstn =>
  "(fun n l -> List.filteri (fun i _ -> i < n) l)".
Extract Inlined Constant Coq.Lists.List.skipn =>
  "(fun n l -> let rec go n l = if n <= 0 then l else match l with [] -> [] | _ :: xs -> go (n - 1) xs in go n l)".
Extract Inlined Constant Coq.Init.Datatypes.andb => "(&&)".
Extract Inlined Constant Coq.Init.Datatypes.orb => "(||)".
Extract Inlined Constant Coq.Init.Datatypes.xorb => "(fun a b -> a <> b)".

Separate Extraction NmTime NmPerms NmCert NmPad NmNonce NmMkem NmLog NmSimd NmGen NmLc.