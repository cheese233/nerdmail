;; nmsimd.wat — the v128 backend of lib/nmsimd, as a hand-written WebAssembly
;; module.
;;
;; This module is *not* linked into any artifact today: wasm_of_ocaml's merge
;; step rejects every user runtime module (docs/SIMD.md §1.3 records the exact
;; "type (ref (exact $func.N)) is not a subtype" failure for six link variants).
;; It exists so that the v128 backend has a real, assembler-checked ABI, and so
;; that scripts/build-nmsimd-wat.sh can keep reporting the upstream blocker
;; instead of pretending the backend works.
;;
;; ABI (also documented in docs/NMSIMD.md §4)
;; -----------------------------------------
;; A v128 never crosses the OCaml boundary: OCaml values are WasmGC values, and
;; an i64 pair is the only representation OCaml can hold.  So every operation is
;; exported once or twice, per 64-bit half, with i32/i64 scalars in and out:
;;
;;   caml_nmsimd_v128_<op>_lo   halves of the operands -> low half of result
;;   caml_nmsimd_v128_<op>_hi   halves of the operands -> high half of result
;;
;; The OCaml wrapper in lib/nmsimd/nmsimd_v128.ml reassembles the pair; that
;; reassembly is the staging bridge of docs/SIMD.md §2.2.
;;
;; Instructions used: v128.and, v128.andnot, v128.or, v128.xor, v128.not,
;; v128.bitselect, i64x2.{splat,replace_lane,extract_lane}, i32x4.{splat,add,sub,eq},
;; i8x16.{splat,add,swizzle}, i64.{shl,shr_u}.

(module

  ;; ---- helpers ------------------------------------------------------
  ;; Build a v128 from its two i64 halves.
  (func $mk (param $lo i64) (param $hi i64) (result v128)
    (i64x2.replace_lane 1 (i64x2.splat (local.get $lo)) (local.get $hi)))

  ;; ---- boolean operations -------------------------------------------
  (func (export "caml_nmsimd_v128_logand_lo") (param i64 i64 i64 i64) (result i64)
    (i64x2.extract_lane 0
      (v128.and (call $mk (local.get 0) (local.get 1))
                (call $mk (local.get 2) (local.get 3)))))
  (func (export "caml_nmsimd_v128_logand_hi") (param i64 i64 i64 i64) (result i64)
    (i64x2.extract_lane 1
      (v128.and (call $mk (local.get 0) (local.get 1))
                (call $mk (local.get 2) (local.get 3)))))

  (func (export "caml_nmsimd_v128_logor_lo") (param i64 i64 i64 i64) (result i64)
    (i64x2.extract_lane 0
      (v128.or (call $mk (local.get 0) (local.get 1))
               (call $mk (local.get 2) (local.get 3)))))
  (func (export "caml_nmsimd_v128_logor_hi") (param i64 i64 i64 i64) (result i64)
    (i64x2.extract_lane 1
      (v128.or (call $mk (local.get 0) (local.get 1))
               (call $mk (local.get 2) (local.get 3)))))

  (func (export "caml_nmsimd_v128_logxor_lo") (param i64 i64 i64 i64) (result i64)
    (i64x2.extract_lane 0
      (v128.xor (call $mk (local.get 0) (local.get 1))
                (call $mk (local.get 2) (local.get 3)))))
  (func (export "caml_nmsimd_v128_logxor_hi") (param i64 i64 i64 i64) (result i64)
    (i64x2.extract_lane 1
      (v128.xor (call $mk (local.get 0) (local.get 1))
                (call $mk (local.get 2) (local.get 3)))))

  (func (export "caml_nmsimd_v128_logandnot_lo") (param i64 i64 i64 i64) (result i64)
    (i64x2.extract_lane 0
      (v128.andnot (call $mk (local.get 0) (local.get 1))
                   (call $mk (local.get 2) (local.get 3)))))
  (func (export "caml_nmsimd_v128_logandnot_hi") (param i64 i64 i64 i64) (result i64)
    (i64x2.extract_lane 1
      (v128.andnot (call $mk (local.get 0) (local.get 1))
                   (call $mk (local.get 2) (local.get 3)))))

  (func (export "caml_nmsimd_v128_lognot_lo") (param i64 i64) (result i64)
    (i64x2.extract_lane 0 (v128.not (call $mk (local.get 0) (local.get 1)))))
  (func (export "caml_nmsimd_v128_lognot_hi") (param i64 i64) (result i64)
    (i64x2.extract_lane 1 (v128.not (call $mk (local.get 0) (local.get 1)))))

  (func (export "caml_nmsimd_v128_bitselect_lo")
      (param i64 i64 i64 i64 i64 i64) (result i64)
    (i64x2.extract_lane 0
      (v128.bitselect (call $mk (local.get 0) (local.get 1))
                      (call $mk (local.get 2) (local.get 3))
                      (call $mk (local.get 4) (local.get 5)))))
  (func (export "caml_nmsimd_v128_bitselect_hi")
      (param i64 i64 i64 i64 i64 i64) (result i64)
    (i64x2.extract_lane 1
      (v128.bitselect (call $mk (local.get 0) (local.get 1))
                      (call $mk (local.get 2) (local.get 3))
                      (call $mk (local.get 4) (local.get 5)))))

  ;; ---- 32-bit lanes -------------------------------------------------
  (func (export "caml_nmsimd_v128_splat32") (param $x i32) (result i64)
    (i64x2.extract_lane 0 (i32x4.splat (local.get $x))))

  (func (export "caml_nmsimd_v128_splat8") (param $x i32) (result i64)
    (i64x2.extract_lane 0 (i8x16.splat (local.get $x))))

  (func $lane32 (param $v v128) (param $i i32) (result i32)
    (if (result i32) (i32.eq (local.get $i) (i32.const 0))
      (then (i32x4.extract_lane 0 (local.get $v)))
      (else (if (result i32) (i32.eq (local.get $i) (i32.const 1))
        (then (i32x4.extract_lane 1 (local.get $v)))
        (else (if (result i32) (i32.eq (local.get $i) (i32.const 2))
          (then (i32x4.extract_lane 2 (local.get $v)))
          (else (i32x4.extract_lane 3 (local.get $v)))))))))

  (func $put32 (param $v v128) (param $i i32) (param $x i32) (result v128)
    (if (result v128) (i32.eq (local.get $i) (i32.const 0))
      (then (i32x4.replace_lane 0 (local.get $v) (local.get $x)))
      (else (if (result v128) (i32.eq (local.get $i) (i32.const 1))
        (then (i32x4.replace_lane 1 (local.get $v) (local.get $x)))
        (else (if (result v128) (i32.eq (local.get $i) (i32.const 2))
          (then (i32x4.replace_lane 2 (local.get $v) (local.get $x)))
          (else (i32x4.replace_lane 3 (local.get $v) (local.get $x)))))))))

  (func (export "caml_nmsimd_v128_extract32")
      (param i64 i64 i32) (result i64)
    (i64.extend_i32_u
      (call $lane32 (call $mk (local.get 0) (local.get 1)) (local.get 2))))

  (func (export "caml_nmsimd_v128_replace32_lo")
      (param i64 i64 i32 i32) (result i64)
    (i64x2.extract_lane 0
      (call $put32 (call $mk (local.get 0) (local.get 1))
                   (local.get 2) (local.get 3))))
  (func (export "caml_nmsimd_v128_replace32_hi")
      (param i64 i64 i32 i32) (result i64)
    (i64x2.extract_lane 1
      (call $put32 (call $mk (local.get 0) (local.get 1))
                   (local.get 2) (local.get 3))))

  (func (export "caml_nmsimd_v128_add32_lo") (param i64 i64 i64 i64) (result i64)
    (i64x2.extract_lane 0
      (i32x4.add (call $mk (local.get 0) (local.get 1))
                 (call $mk (local.get 2) (local.get 3)))))
  (func (export "caml_nmsimd_v128_add32_hi") (param i64 i64 i64 i64) (result i64)
    (i64x2.extract_lane 1
      (i32x4.add (call $mk (local.get 0) (local.get 1))
                 (call $mk (local.get 2) (local.get 3)))))

  (func (export "caml_nmsimd_v128_sub32_lo") (param i64 i64 i64 i64) (result i64)
    (i64x2.extract_lane 0
      (i32x4.sub (call $mk (local.get 0) (local.get 1))
                 (call $mk (local.get 2) (local.get 3)))))
  (func (export "caml_nmsimd_v128_sub32_hi") (param i64 i64 i64 i64) (result i64)
    (i64x2.extract_lane 1
      (i32x4.sub (call $mk (local.get 0) (local.get 1))
                 (call $mk (local.get 2) (local.get 3)))))

  (func (export "caml_nmsimd_v128_cmpeq32_lo") (param i64 i64 i64 i64) (result i64)
    (i64x2.extract_lane 0
      (i32x4.eq (call $mk (local.get 0) (local.get 1))
                (call $mk (local.get 2) (local.get 3)))))
  (func (export "caml_nmsimd_v128_cmpeq32_hi") (param i64 i64 i64 i64) (result i64)
    (i64x2.extract_lane 1
      (i32x4.eq (call $mk (local.get 0) (local.get 1))
                (call $mk (local.get 2) (local.get 3)))))

  ;; ---- 8-bit lanes --------------------------------------------------
  (func (export "caml_nmsimd_v128_add8_lo") (param i64 i64 i64 i64) (result i64)
    (i64x2.extract_lane 0
      (i8x16.add (call $mk (local.get 0) (local.get 1))
                 (call $mk (local.get 2) (local.get 3)))))
  (func (export "caml_nmsimd_v128_add8_hi") (param i64 i64 i64 i64) (result i64)
    (i64x2.extract_lane 1
      (i8x16.add (call $mk (local.get 0) (local.get 1))
                 (call $mk (local.get 2) (local.get 3)))))

  ;; i8x16.swizzle is the dynamic byte permutation (the `shuffle` instructions
  ;; need a literal index vector, which a foreign-call ABI cannot build).
  (func (export "caml_nmsimd_v128_shuffle8")
      (param $lo i64) (param $hi i64)
      (param $i0 i32) (param $i1 i32) (param $i2 i32) (param $i3 i32)
      (param $i4 i32) (param $i5 i32) (param $i6 i32) (param $i7 i32)
      (param $i8 i32) (param $i9 i32) (param $i10 i32) (param $i11 i32)
      (param $i12 i32) (param $i13 i32) (param $i14 i32) (param $i15 i32)
      (result i64)
    (local $idx v128)
    (local.set $idx (i8x16.splat (i32.const 0)))
    (local.set $idx (i8x16.replace_lane 0 (local.get $idx) (local.get $i0)))
    (local.set $idx (i8x16.replace_lane 1 (local.get $idx) (local.get $i1)))
    (local.set $idx (i8x16.replace_lane 2 (local.get $idx) (local.get $i2)))
    (local.set $idx (i8x16.replace_lane 3 (local.get $idx) (local.get $i3)))
    (local.set $idx (i8x16.replace_lane 4 (local.get $idx) (local.get $i4)))
    (local.set $idx (i8x16.replace_lane 5 (local.get $idx) (local.get $i5)))
    (local.set $idx (i8x16.replace_lane 6 (local.get $idx) (local.get $i6)))
    (local.set $idx (i8x16.replace_lane 7 (local.get $idx) (local.get $i7)))
    (local.set $idx (i8x16.replace_lane 8 (local.get $idx) (local.get $i8)))
    (local.set $idx (i8x16.replace_lane 9 (local.get $idx) (local.get $i9)))
    (local.set $idx (i8x16.replace_lane 10 (local.get $idx) (local.get $i10)))
    (local.set $idx (i8x16.replace_lane 11 (local.get $idx) (local.get $i11)))
    (local.set $idx (i8x16.replace_lane 12 (local.get $idx) (local.get $i12)))
    (local.set $idx (i8x16.replace_lane 13 (local.get $idx) (local.get $i13)))
    (local.set $idx (i8x16.replace_lane 14 (local.get $idx) (local.get $i14)))
    (local.set $idx (i8x16.replace_lane 15 (local.get $idx) (local.get $i15)))
    (i64x2.extract_lane 0
      (i8x16.swizzle (call $mk (local.get $lo) (local.get $hi)) (local.get $idx))))

  ;; ---- whole-vector logical shifts ----------------------------------
  ;; bit i of the result is bit (i - k) for shl and bit (i + k) for shr, with
  ;; zeros shifted in: the operation NmSimd.v §5 proves (GHASH's mulx step).
  (func $shl_lo (param $lo i64) (param $hi i64) (param $k i64) (result i64)
    (if (result i64) (i64.eqz (local.get $k))
      (then (local.get $lo))
      (else (if (result i64) (i64.lt_u (local.get $k) (i64.const 64))
        (then (i64.or (i64.shl (local.get $lo) (local.get $k))
                      (i64.shr_u (local.get $hi)
                                 (i64.sub (i64.const 64) (local.get $k)))))
        (else (if (result i64) (i64.lt_u (local.get $k) (i64.const 128))
          (then (i64.shl (local.get $hi)
                         (i64.sub (local.get $k) (i64.const 64))))
          (else (i64.const 0))))))))

  (func $shl_hi (param $lo i64) (param $hi i64) (param $k i64) (result i64)
    (if (result i64) (i64.eqz (local.get $k))
      (then (local.get $hi))
      (else (if (result i64) (i64.lt_u (local.get $k) (i64.const 64))
        (then (i64.shl (local.get $hi) (local.get $k)))
        (else (i64.const 0))))))

  (func $shr_lo (param $lo i64) (param $hi i64) (param $k i64) (result i64)
    (if (result i64) (i64.eqz (local.get $k))
      (then (local.get $lo))
      (else (if (result i64) (i64.lt_u (local.get $k) (i64.const 64))
        (then (i64.shr_u (local.get $lo) (local.get $k)))
        (else (if (result i64) (i64.lt_u (local.get $k) (i64.const 128))
          (then (i64.or
                  (i64.shr_u (local.get $hi)
                             (i64.sub (local.get $k) (i64.const 64)))
                  (i64.shl (local.get $lo)
                           (i64.sub (i64.const 128) (local.get $k)))))
          (else (i64.const 0))))))))

  (func $shr_hi (param $lo i64) (param $hi i64) (param $k i64) (result i64)
    (if (result i64) (i64.eqz (local.get $k))
      (then (local.get $hi))
      (else (if (result i64) (i64.lt_u (local.get $k) (i64.const 64))
        (then (i64.or (i64.shr_u (local.get $hi) (local.get $k))
                      (i64.shl (local.get $lo)
                               (i64.sub (i64.const 64) (local.get $k)))))
        (else (i64.const 0))))))

  (func (export "caml_nmsimd_v128_shl_lo") (param i64 i64 i64) (result i64)
    (call $shl_lo (local.get 0) (local.get 1) (local.get 2)))
  (func (export "caml_nmsimd_v128_shl_hi") (param i64 i64 i64) (result i64)
    (call $shl_hi (local.get 0) (local.get 1) (local.get 2)))
  (func (export "caml_nmsimd_v128_shr_lo") (param i64 i64 i64) (result i64)
    (call $shr_lo (local.get 0) (local.get 1) (local.get 2)))
  (func (export "caml_nmsimd_v128_shr_hi") (param i64 i64 i64) (result i64)
    (call $shr_hi (local.get 0) (local.get 1) (local.get 2)))
)