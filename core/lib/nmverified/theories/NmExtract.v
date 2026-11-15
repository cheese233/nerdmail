(** * Extraction driver: Coq model -> OCaml (lib/nmverified_ocaml).

    [Separate Extraction] below writes [NmTime.ml(i)], [NmPerms.ml(i)] and
    [NmCert.ml(i)].  The Makefile runs it from a scratch directory, copies
    exactly those files into [../nmverified_ocaml], and compiles them with
    [ocamlc -c] in an empty directory: that is the check that the extracted
    code needs nothing beyond the OCaml standard library.  (Coq's extraction
    also emits a few empty or unreferenced modules for the standard library;
    they are not copied.)

    The extracted code must depend only on the OCaml standard library, so every
    standard-library constant used by the model is mapped explicitly:

    - [nat] -> OCaml [int], via [ExtrOcamlNatInt];
    - [bool] -> [bool], [option] -> [option], [list] -> [list] (built into
      [Extraction]/[ExtrOcamlBasic]);
    - [string] -> OCaml [string], via [ExtrOcamlNativeString];
    - arithmetic:

        [Nat.add]  = [ + ]        (OCaml integers; same semantics, no overflow
                                   for the slot ranges in spec §2)
        [Nat.mul]  = [ * ]
        [Nat.sub]  = truncating subtraction, matching [Nat.sub] on [nat]
        [Nat.div]  = [ / ] guarded on a zero divisor, matching [Nat.div] x 0 = 0
        [Nat.leb]  = [ <= ]
        [Nat.ltb]  = [ < ]

      these are the only pieces of "trusted extraction" for numbers; the
      mappings and the OCaml arithmetic semantics are documented as part of the
      trusted base in docs/VERIFICATION.md.

    [Nat.eqb] is already mapped to [ = ] by [ExtrOcamlNatInt]. *)

Require Import Extraction.
Require Import Coq.extraction.ExtrOcamlNatInt.
Require Import Coq.extraction.ExtrOcamlNativeString.
Require Import NmTime NmPerms NmCert.

Extract Inlined Constant Nat.add => "( + )".
Extract Inlined Constant Nat.mul => "( * )".
Extract Inlined Constant Nat.sub => "(fun a b -> if b <= a then a - b else 0)".
Extract Inlined Constant PeanoNat.Nat.div => "(fun a b -> if b = 0 then 0 else a / b)".
Extract Inlined Constant PeanoNat.Nat.leb => "(<=)".
Extract Inlined Constant PeanoNat.Nat.ltb => "(<)".
Extract Inlined Constant implb => "(fun b1 b2 -> if b1 then b2 else true)".
Extract Inlined Constant negb => "not".

Separate Extraction NmTime NmPerms NmCert.
