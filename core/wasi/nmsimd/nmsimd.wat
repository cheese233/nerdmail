;; nmsimd.wat — the v128 backend of lib/nmsimd, as a Wasm runtime module for
;; wasm_of_ocaml.  Hand-written (P15): no generator, no Python in the build.
;;
;; ABI.  A runtime module is linked with
;;     wasm_of_ocaml [RUNTIME_FILE] prog.bc
;; and the documented contract (https://ocsigen.org/js_of_ocaml/latest/
;; js_of_ocaml/wasm_runtime.html) is that *every export* takes parameters and
;; returns a value of type `(ref eq)`.  Exporting raw i32/i64 is what made the
;; P13 linkage attempts fail with
;;     type (ref (exact $func.N)) is not a subtype of (ref $func.N)
;; Inside, values are converted once at the boundary:
;;     OCaml int       <-> (ref i31)            i31.get_s / ref.i31
;;     OCaml int32     <-> boxed int32 struct   Int32_val / caml_copy_int32
;;     OCaml int64     <-> boxed int64 struct   Int64_val / caml_copy_int64
;;     string / bytes  <-> (type $bytes (array (mut i8))), read and written in
;;                         place: no staging copy and no linear memory, so the
;;                         merged artifact keeps its single memory (Workers).
;;
;; WHAT LIVES HERE, AND WHY.  wasm_of_ocaml compiles OCaml bytecode, which has
;; no `v128`; every OCaml->wasm primitive call crosses a `(ref eq)` boundary.
;; The P13 measurement of a per-operation SIMD API expressed in OCaml was
;; 0.38-0.83 ms per 256-byte AES batch against 5-7 us for the in-place kernel
;; (docs/NMSIMD.md §6).  So the vector inner loops stay in WAT; everything that
;; OCaml can express stays in OCaml:
;;   * OCaml owns the AES-256 key schedule (Nmcore.Aes.round_key), the
;;     bitslicing of the 15 round keys into the slice layout, the counter-block
;;     construction, batch/tail scheduling, buffer offsets, length policy,
;;     error paths and the choice of kernel;
;;   * this module receives ready-made inputs - the bitsliced round keys as a
;;     $bytes blob, the 16-byte J0 counter block, src, dst, the first counter
;;     and the byte length - and does vector arithmetic in place.
;;
;; THE CANONICAL LAYOUT (Kasper-Schwabe, CHES 2009).  A batch is **8 blocks**.
;; The state is **8 v128 slices**; slice b holds bit b of all 128 bytes of the
;; 8 blocks.  Inside a slice, bit position 8*k + blk is bit b of byte k of
;; block blk, i.e. v128 byte k holds the 8 blocks' bits side by side:
;;
;;     slice b:  byte 0    byte 1   ...  byte 15
;;               ^^^^^^    ^^^^^^        ^^^^^^^
;;               8 block bits for each state byte position k
;;
;; with byte position k = 4*c + r (AES state byte (r, c), r = row 0..3).  With
;; that layout the whole cipher is loop-structured and every construct below
;; is written ONCE, whatever the number of blocks:
;;   * SubBytes  - the 115-gate Boyar-Peralta network over the 8 slices
;;                 ($sbox, one copy; it is also the S-box oracle the wasm test
;;                 sweeps over all 256 values, which is what pins the
;;                 transcription to lib/nmcore/aes_bs.ml);
;;   * ShiftRows - one i8x16.shuffle with a constant index vector per slice
;;                 (byte k_out = 4*c+r takes byte 4*((c+r) mod 4)+r);
;;   * MixColumns - the explicit xor/xtime network on the slices: the three
;;                 per-column rotations are i8x16.shuffles, t = a0^a1^a2^a3,
;;                 and xtime is the bit-plane identity
;;                 w0=u7, w1=u0^u7, w2=u1, w3=u2^u7, w4=u3^u7, w5=u4,
;;                 w6=u5, w7=u6 (no per-byte carry: slices are bit planes);
;;   * AddRoundKey - 8 xors against the OCaml-made round-key blob;
;;   * the 14 rounds are a `loop`.
;; The old generated module had a 16-block x 4-row x 8-plane layout which
;; could not be indexed dynamically, so the four rows were written out four
;; times and all rounds were unrolled (282 KB).  Switching the layout is what
;; removed the need for a generator: this file is small enough to audit.
;;
;; `$bytes` blobs exchanged with OCaml:
;;   round keys (caml_nmsimd_ctr_xor): 15 rounds x 8 slices x 16 bytes = 1920
;;     bytes; byte k of slice b is 0xFF iff bit b of round-key byte k is 1
;;     (all 8 blocks share the key, so the mask is block-independent);
;;   iv: the 16-byte J0 counter block (nonce || 00000001); WAT rewrites the low
;;     32 bits per block and never reads bytes 12..15 of it;
;;   GHASH h: 16 bytes big-endian (the caller hands over the byteswapped pair).
;;
;; Constant time: the data path is a fixed boolean circuit (115 gates x 14
;; rounds), the only loops have public bounds (round number, block count, the
;; fixed 128 GHASH iterations), no array is indexed by key/plaintext/data, and
;; there is no branch on a secret.  The only secret-dependent values are
;; operands of v128 boolean ops.
(module
  (type $bytes (array (mut i8)))
  ;; separate identity for the round-key scratch in GHASH-free paths: the
  ;; i8 arrays below are all the same physical type, the aliases only document
  ;; intent.
  (type $i8a (array (mut i8)))
  (type $v128a (array (mut v128)))

  ;; P16 — the linear-memory arena (docs/NMBUF.md).  The module imports the
  ;; runtime's *single* memory (no multi-memory: Workers support is
  ;; unverified), grows pages with memory.grow and owns them for the life of
  ;; the instance.  Offsets exchanged with OCaml are absolute addresses into
  ;; it.  Growing here is safe because the runtime's own heap (the WasmGC
  ;; heap) is not in this memory and the OCaml allocator tracks every region
  ;; it was handed (probe 13 measures that a second grow is not necessarily
  ;; adjacent to the first).
  (import "env" "memory" (memory $mem 1))

  (import "env" "Int32_val" (func $Int32_val (param (ref eq)) (result i32)))
  (import "env" "caml_copy_int32"
    (func $caml_copy_int32 (param i32) (result (ref eq))))
  (import "env" "Int64_val" (func $Int64_val (param (ref eq)) (result i64)))
  (import "env" "caml_copy_int64"
    (func $caml_copy_int64 (param i64) (result (ref eq))))

  (global $arena_base (mut i32) (i32.const 0))
  (global $arena_end (mut i32) (i32.const 0))

  ;; an OCaml int argument (an i31)
  (func $i31 (param $x (ref eq)) (result i32)
    (i31.get_s (ref.cast (ref i31) (local.get $x))))

  ;; an OCaml int result
  (func $v31 (param $x i32) (result (ref eq))
    (ref.i31 (local.get $x)))

  ;; a v128 from its two 64-bit halves (lane 0 = low half)
  (func $mk (param $lo i64) (param $hi i64) (result v128)
    (i64x2.replace_lane 1 (i64x2.splat (local.get $lo)) (local.get $hi)))

  ;; the low 64-bit half of a boxed int64 operand
  (func $ld (param $x (ref eq)) (result i64)
    (call $Int64_val (local.get $x)))

  ;; byte $i of $a, or 0 past the end (GHASH zero-pads its tail block)
  (func $byte_or0 (param $a (ref $bytes)) (param $i i32) (param $len i32)
        (result i32)
    (if (result i32) (i32.lt_u (local.get $i) (local.get $len))
      (then (array.get_u $bytes (local.get $a) (local.get $i)))
      (else (i32.const 0))))

  ;; 16 bytes at $off as the two big-endian 64-bit halves of a GHASH value:
  ;; lane 1 = bytes 0..7 (most significant half), lane 0 = bytes 8..15
  (func $load16_be (param $a (ref $bytes)) (param $off i32) (param $len i32)
        (result v128)
    (local $hi i64) (local $lo i64) (local $j i32) (local $c i32)
    (local.set $j (i32.const 0))
    (block $d0 (loop $l0
      (br_if $d0 (i32.ge_u (local.get $j) (i32.const 8)))
      (local.set $c (call $byte_or0 (local.get $a)
        (i32.add (local.get $off) (local.get $j)) (local.get $len)))
      (local.set $hi (i64.or (i64.shl (local.get $hi) (i64.const 8))
                             (i64.extend_i32_u (local.get $c))))
      (local.set $j (i32.add (local.get $j) (i32.const 1)))
      (br $l0)))
    (local.set $j (i32.const 8))
    (block $d1 (loop $l1
      (br_if $d1 (i32.ge_u (local.get $j) (i32.const 16)))
      (local.set $c (call $byte_or0 (local.get $a)
        (i32.add (local.get $off) (local.get $j)) (local.get $len)))
      (local.set $lo (i64.or (i64.shl (local.get $lo) (i64.const 8))
                             (i64.extend_i32_u (local.get $c))))
      (local.set $j (i32.add (local.get $j) (i32.const 1)))
      (br $l1)))
    (call $mk (local.get $lo) (local.get $hi)))

  ;; store the two halves big-endian at $off
  (func $store16_be (param $a (ref $bytes)) (param $off i32) (param $z v128)
    (local $j i32) (local $w i64) (local $sh i64)
    (local.set $j (i32.const 0))
    (block $d0 (loop $l0
      (br_if $d0 (i32.ge_u (local.get $j) (i32.const 16)))
      (if (i32.lt_u (local.get $j) (i32.const 8))
        (then (local.set $w (i64x2.extract_lane 1 (local.get $z))))
        (else (local.set $w (i64x2.extract_lane 0 (local.get $z)))))
      (local.set $sh (i64.mul
        (i64.extend_i32_u (i32.sub (i32.const 7)
          (i32.and (local.get $j) (i32.const 7))))
        (i64.const 8)))
      (array.set $bytes (local.get $a)
        (i32.add (local.get $off) (local.get $j))
        (i32.and (i32.wrap_i64 (i64.shr_u (local.get $w) (local.get $sh)))
                  (i32.const 0xFF)))
      (local.set $j (i32.add (local.get $j) (i32.const 1)))
      (br $l0))))

  ;; ---- 8x8 bit-matrix transpose, done on both 64-bit lanes at once --------
  ;; The Aes_bs.transpose8 / NmSimd.v §13 identity: bit (8*i+j) of the result is
  ;; bit (8*j+i) of the input.  It is an involution and is used here in both
  ;; directions (counter bytes -> slice bits, slice bits -> ciphertext bytes).
  ;; The proved statement is the permutation, not the three-mask SWAR sequence
  ;; (docs/NMSIMD.md §5); the artifact pins the latter with the S-box sweep and
  ;; the CTR vectors.
  (func $transpose8 (param $v v128) (result v128)
    (local $t v128)
    (local.set $t (v128.and
      (v128.xor (local.get $v) (i64x2.shr_u (local.get $v) (i32.const 7)))
      (v128.const i64x2 0x00AA00AA00AA00AA 0x00AA00AA00AA00AA)))
    (local.set $v (v128.xor (v128.xor (local.get $v) (local.get $t))
      (i64x2.shl (local.get $t) (i32.const 7))))
    (local.set $t (v128.and
      (v128.xor (local.get $v) (i64x2.shr_u (local.get $v) (i32.const 14)))
      (v128.const i64x2 0x0000CCCC0000CCCC 0x0000CCCC0000CCCC)))
    (local.set $v (v128.xor (v128.xor (local.get $v) (local.get $t))
      (i64x2.shl (local.get $t) (i32.const 14))))
    (local.set $t (v128.and
      (v128.xor (local.get $v) (i64x2.shr_u (local.get $v) (i32.const 28)))
      (v128.const i64x2 0x00000000F0F0F0F0 0x00000000F0F0F0F0)))
    (v128.xor (v128.xor (local.get $v) (local.get $t))
      (i64x2.shl (local.get $t) (i32.const 28))))

  ;; ---- SubBytes: the 115-gate Boyar-Peralta AES S-box, ONE copy -----------
  ;; Source: J. Boyar and R. Peralta, "A depth-16 circuit for the AES S-box"
  ;; (IACR ePrint 2011/332), as transcribed in gate order by
  ;; lib/nmcore/aes_bs.ml (sbox_planes).  Slice b is bit b, so network input
  ;; x_j is slice 7-j and network output s_j lands in slice 7-j; that is the
  ;; same MSB-first convention the OCaml transcription uses.
  ;; Pinned by: test/unit/test_nmsimd_v128.ml sweeps all 256 values through
  ;; caml_nmsimd_abi_subword4, which calls this function.  Nothing else in the
  ;; tree duplicates the gate list: the OCaml bitslice IS aes_bs.ml, and the
  ;; wasm test is what keeps the two honest.
  (func $sbox (param $a0 v128) (param $a1 v128) (param $a2 v128)
        (param $a3 v128) (param $a4 v128) (param $a5 v128)
        (param $a6 v128) (param $a7 v128) (param $out (ref $v128a))
    (local $y0 v128) (local $y1 v128) (local $y2 v128) (local $y3 v128)
    (local $y4 v128) (local $y5 v128) (local $y6 v128) (local $y7 v128)
    (local $y8 v128) (local $y9 v128) (local $y10 v128) (local $y11 v128)
    (local $y12 v128) (local $y13 v128) (local $y14 v128) (local $y15 v128)
    (local $y16 v128) (local $y17 v128) (local $y18 v128) (local $y19 v128)
    (local $y20 v128) (local $y21 v128)
    (local $t0 v128) (local $t1 v128) (local $t2 v128) (local $t3 v128)
    (local $t4 v128) (local $t5 v128) (local $t6 v128) (local $t7 v128)
    (local $t8 v128) (local $t9 v128) (local $t10 v128) (local $t11 v128)
    (local $t12 v128) (local $t13 v128) (local $t14 v128) (local $t15 v128)
    (local $t16 v128) (local $t17 v128) (local $t18 v128) (local $t19 v128)
    (local $t20 v128) (local $t21 v128) (local $t22 v128) (local $t23 v128)
    (local $t24 v128) (local $t25 v128) (local $t26 v128) (local $t27 v128)
    (local $t28 v128) (local $t29 v128) (local $t30 v128) (local $t31 v128)
    (local $t32 v128) (local $t33 v128) (local $t34 v128) (local $t35 v128)
    (local $t36 v128) (local $t37 v128) (local $t38 v128) (local $t39 v128)
    (local $t40 v128) (local $t41 v128) (local $t42 v128) (local $t43 v128)
    (local $t44 v128) (local $t45 v128) (local $t46 v128) (local $t47 v128)
    (local $t48 v128) (local $t49 v128) (local $t50 v128) (local $t51 v128)
    (local $t52 v128) (local $t53 v128) (local $t54 v128) (local $t55 v128)
    (local $t56 v128) (local $t57 v128) (local $t58 v128) (local $t59 v128)
    (local $t60 v128) (local $t61 v128) (local $t62 v128) (local $t63 v128)
    (local $t64 v128) (local $t65 v128) (local $t66 v128) (local $t67 v128)
    (local $z0 v128) (local $z1 v128) (local $z2 v128) (local $z3 v128)
    (local $z4 v128) (local $z5 v128) (local $z6 v128) (local $z7 v128)
    (local $z8 v128) (local $z9 v128) (local $z10 v128) (local $z11 v128)
    (local $z12 v128) (local $z13 v128) (local $z14 v128) (local $z15 v128)
    (local $z16 v128) (local $z17 v128)
    (local $s0 v128) (local $s1 v128) (local $s2 v128) (local $s3 v128)
    (local $s4 v128) (local $s5 v128) (local $s6 v128) (local $s7 v128)
    ;; ---- 115 gates, in the published order (a0..a7 are the slices) --------
  (local.set $y14 (v128.xor (local.get $a4) (local.get $a2)))
  (local.set $y13 (v128.xor (local.get $a7) (local.get $a1)))
  (local.set $y9 (v128.xor (local.get $a7) (local.get $a4)))
  (local.set $y8 (v128.xor (local.get $a7) (local.get $a2)))
  (local.set $t0 (v128.xor (local.get $a6) (local.get $a5)))
  (local.set $y1 (v128.xor (local.get $t0) (local.get $a0)))
  (local.set $y4 (v128.xor (local.get $y1) (local.get $a4)))
  (local.set $y12 (v128.xor (local.get $y13) (local.get $y14)))
  (local.set $y2 (v128.xor (local.get $y1) (local.get $a7)))
  (local.set $y5 (v128.xor (local.get $y1) (local.get $a1)))
  (local.set $y3 (v128.xor (local.get $y5) (local.get $y8)))
  (local.set $t1 (v128.xor (local.get $a3) (local.get $y12)))
  (local.set $y15 (v128.xor (local.get $t1) (local.get $a2)))
  (local.set $y20 (v128.xor (local.get $t1) (local.get $a6)))
  (local.set $y6 (v128.xor (local.get $y15) (local.get $a0)))
  (local.set $y10 (v128.xor (local.get $y15) (local.get $t0)))
  (local.set $y11 (v128.xor (local.get $y20) (local.get $y9)))
  (local.set $y7 (v128.xor (local.get $a0) (local.get $y11)))
  (local.set $y17 (v128.xor (local.get $y10) (local.get $y11)))
  (local.set $y19 (v128.xor (local.get $y10) (local.get $y8)))
  (local.set $y16 (v128.xor (local.get $t0) (local.get $y11)))
  (local.set $y21 (v128.xor (local.get $y13) (local.get $y16)))
  (local.set $y18 (v128.xor (local.get $a7) (local.get $y16)))
  (local.set $t2 (v128.and (local.get $y12) (local.get $y15)))
  (local.set $t3 (v128.and (local.get $y3) (local.get $y6)))
  (local.set $t4 (v128.xor (local.get $t3) (local.get $t2)))
  (local.set $t5 (v128.and (local.get $y4) (local.get $a0)))
  (local.set $t6 (v128.xor (local.get $t5) (local.get $t2)))
  (local.set $t7 (v128.and (local.get $y13) (local.get $y16)))
  (local.set $t8 (v128.and (local.get $y5) (local.get $y1)))
  (local.set $t9 (v128.xor (local.get $t8) (local.get $t7)))
  (local.set $t10 (v128.and (local.get $y2) (local.get $y7)))
  (local.set $t11 (v128.xor (local.get $t10) (local.get $t7)))
  (local.set $t12 (v128.and (local.get $y9) (local.get $y11)))
  (local.set $t13 (v128.and (local.get $y14) (local.get $y17)))
  (local.set $t14 (v128.xor (local.get $t13) (local.get $t12)))
  (local.set $t15 (v128.and (local.get $y8) (local.get $y10)))
  (local.set $t16 (v128.xor (local.get $t15) (local.get $t12)))
  (local.set $t17 (v128.xor (local.get $t4) (local.get $t14)))
  (local.set $t18 (v128.xor (local.get $t6) (local.get $t16)))
  (local.set $t19 (v128.xor (local.get $t9) (local.get $t14)))
  (local.set $t20 (v128.xor (local.get $t11) (local.get $t16)))
  (local.set $t21 (v128.xor (local.get $t17) (local.get $y20)))
  (local.set $t22 (v128.xor (local.get $t18) (local.get $y19)))
  (local.set $t23 (v128.xor (local.get $t19) (local.get $y21)))
  (local.set $t24 (v128.xor (local.get $t20) (local.get $y18)))
  (local.set $t25 (v128.xor (local.get $t21) (local.get $t22)))
  (local.set $t26 (v128.and (local.get $t21) (local.get $t23)))
  (local.set $t27 (v128.xor (local.get $t24) (local.get $t26)))
  (local.set $t28 (v128.and (local.get $t25) (local.get $t27)))
  (local.set $t29 (v128.xor (local.get $t28) (local.get $t22)))
  (local.set $t30 (v128.xor (local.get $t23) (local.get $t24)))
  (local.set $t31 (v128.xor (local.get $t22) (local.get $t26)))
  (local.set $t32 (v128.and (local.get $t31) (local.get $t30)))
  (local.set $t33 (v128.xor (local.get $t32) (local.get $t24)))
  (local.set $t34 (v128.xor (local.get $t23) (local.get $t33)))
  (local.set $t35 (v128.xor (local.get $t27) (local.get $t33)))
  (local.set $t36 (v128.and (local.get $t24) (local.get $t35)))
  (local.set $t37 (v128.xor (local.get $t36) (local.get $t34)))
  (local.set $t38 (v128.xor (local.get $t27) (local.get $t36)))
  (local.set $t39 (v128.and (local.get $t29) (local.get $t38)))
  (local.set $t40 (v128.xor (local.get $t25) (local.get $t39)))
  (local.set $t41 (v128.xor (local.get $t40) (local.get $t37)))
  (local.set $t42 (v128.xor (local.get $t29) (local.get $t33)))
  (local.set $t43 (v128.xor (local.get $t29) (local.get $t40)))
  (local.set $t44 (v128.xor (local.get $t33) (local.get $t37)))
  (local.set $t45 (v128.xor (local.get $t42) (local.get $t41)))
  (local.set $z0 (v128.and (local.get $t44) (local.get $y15)))
  (local.set $z1 (v128.and (local.get $t37) (local.get $y6)))
  (local.set $z2 (v128.and (local.get $t33) (local.get $a0)))
  (local.set $z3 (v128.and (local.get $t43) (local.get $y16)))
  (local.set $z4 (v128.and (local.get $t40) (local.get $y1)))
  (local.set $z5 (v128.and (local.get $t29) (local.get $y7)))
  (local.set $z6 (v128.and (local.get $t42) (local.get $y11)))
  (local.set $z7 (v128.and (local.get $t45) (local.get $y17)))
  (local.set $z8 (v128.and (local.get $t41) (local.get $y10)))
  (local.set $z9 (v128.and (local.get $t44) (local.get $y12)))
  (local.set $z10 (v128.and (local.get $t37) (local.get $y3)))
  (local.set $z11 (v128.and (local.get $t33) (local.get $y4)))
  (local.set $z12 (v128.and (local.get $t43) (local.get $y13)))
  (local.set $z13 (v128.and (local.get $t40) (local.get $y5)))
  (local.set $z14 (v128.and (local.get $t29) (local.get $y2)))
  (local.set $z15 (v128.and (local.get $t42) (local.get $y9)))
  (local.set $z16 (v128.and (local.get $t45) (local.get $y14)))
  (local.set $z17 (v128.and (local.get $t41) (local.get $y8)))
  (local.set $t46 (v128.xor (local.get $z15) (local.get $z16)))
  (local.set $t47 (v128.xor (local.get $z10) (local.get $z11)))
  (local.set $t48 (v128.xor (local.get $z5) (local.get $z13)))
  (local.set $t49 (v128.xor (local.get $z9) (local.get $z10)))
  (local.set $t50 (v128.xor (local.get $z2) (local.get $z12)))
  (local.set $t51 (v128.xor (local.get $z2) (local.get $z5)))
  (local.set $t52 (v128.xor (local.get $z7) (local.get $z8)))
  (local.set $t53 (v128.xor (local.get $z0) (local.get $z3)))
  (local.set $t54 (v128.xor (local.get $z6) (local.get $z7)))
  (local.set $t55 (v128.xor (local.get $z16) (local.get $z17)))
  (local.set $t56 (v128.xor (local.get $z12) (local.get $t48)))
  (local.set $t57 (v128.xor (local.get $t50) (local.get $t53)))
  (local.set $t58 (v128.xor (local.get $z4) (local.get $t46)))
  (local.set $t59 (v128.xor (local.get $z3) (local.get $t54)))
  (local.set $t60 (v128.xor (local.get $t46) (local.get $t57)))
  (local.set $t61 (v128.xor (local.get $z14) (local.get $t57)))
  (local.set $t62 (v128.xor (local.get $t52) (local.get $t58)))
  (local.set $t63 (v128.xor (local.get $t49) (local.get $t58)))
  (local.set $t64 (v128.xor (local.get $z4) (local.get $t59)))
  (local.set $t65 (v128.xor (local.get $t61) (local.get $t62)))
  (local.set $t66 (v128.xor (local.get $z1) (local.get $t63)))
  (local.set $s0 (v128.xor (local.get $t59) (local.get $t63)))
  (local.set $s6 (v128.xor (local.get $t56) (v128.not (local.get $t62))))
  (local.set $s7 (v128.xor (local.get $t48) (v128.not (local.get $t60))))
  (local.set $t67 (v128.xor (local.get $t64) (local.get $t65)))
  (local.set $s3 (v128.xor (local.get $t53) (local.get $t66)))
  (local.set $s4 (v128.xor (local.get $t51) (local.get $t66)))
  (local.set $s5 (v128.xor (local.get $t47) (local.get $t65)))
  (local.set $s1 (v128.xor (local.get $t64) (v128.not (local.get $s3))))
  (local.set $s2 (v128.xor (local.get $t55) (v128.not (local.get $t67))))
    ;; new slice i = s_{7-i} (same MSB-first convention on both sides)
    (array.set $v128a (local.get $out) (i32.const 0) (local.get $s7))
    (array.set $v128a (local.get $out) (i32.const 1) (local.get $s6))
    (array.set $v128a (local.get $out) (i32.const 2) (local.get $s5))
    (array.set $v128a (local.get $out) (i32.const 3) (local.get $s4))
    (array.set $v128a (local.get $out) (i32.const 4) (local.get $s3))
    (array.set $v128a (local.get $out) (i32.const 5) (local.get $s2))
    (array.set $v128a (local.get $out) (i32.const 6) (local.get $s1))
    (array.set $v128a (local.get $out) (i32.const 7) (local.get $s0)))

  ;; ---- the 8-block AES-256 batch ----------------------------------------
  ;; $st[0..8) holds the input slices and receives the ciphertext slices;
  ;; $rk[0..120) is the 15 x 8 slice round keys; $sout is the $sbox output
  ;; scratch.  This is the whole cipher: init key, 14 looped rounds.
  (func $aes_batch (param $rk (ref $v128a)) (param $st (ref $v128a))
        (param $sout (ref $v128a))
    (local $round i32)
    (local $v0 v128) (local $v1 v128) (local $v2 v128) (local $v3 v128)
    (local $v4 v128) (local $v5 v128) (local $v6 v128) (local $v7 v128)
    (local $r0 v128) (local $r1 v128) (local $r2 v128) (local $t0 v128)
    (local $r3 v128) (local $r4 v128) (local $r5 v128) (local $t1 v128)
    (local $r6 v128) (local $r7 v128) (local $r8 v128) (local $t2 v128)
    (local $r9 v128) (local $r10 v128) (local $r11 v128) (local $t3 v128)
    (local $r12 v128) (local $r13 v128) (local $r14 v128) (local $t4 v128)
    (local $r15 v128) (local $r16 v128) (local $r17 v128) (local $t5 v128)
    (local $r18 v128) (local $r19 v128) (local $r20 v128) (local $t6 v128)
    (local $r21 v128) (local $r22 v128) (local $r23 v128) (local $t7 v128)
    (local $u0 v128) (local $u1 v128) (local $u2 v128) (local $u3 v128)
    (local $u4 v128) (local $u5 v128) (local $u6 v128) (local $u7 v128)
    (local $w0 v128) (local $w1 v128) (local $w2 v128) (local $w3 v128)
    (local $w4 v128) (local $w5 v128) (local $w6 v128) (local $w7 v128)
    ;; state <- st, then AddRoundKey 0
    (local.set $v0 (v128.xor (array.get $v128a (local.get $st) (i32.const 0))
                             (array.get $v128a (local.get $rk) (i32.const 0))))
    (local.set $v1 (v128.xor (array.get $v128a (local.get $st) (i32.const 1))
                             (array.get $v128a (local.get $rk) (i32.const 1))))
    (local.set $v2 (v128.xor (array.get $v128a (local.get $st) (i32.const 2))
                             (array.get $v128a (local.get $rk) (i32.const 2))))
    (local.set $v3 (v128.xor (array.get $v128a (local.get $st) (i32.const 3))
                             (array.get $v128a (local.get $rk) (i32.const 3))))
    (local.set $v4 (v128.xor (array.get $v128a (local.get $st) (i32.const 4))
                             (array.get $v128a (local.get $rk) (i32.const 4))))
    (local.set $v5 (v128.xor (array.get $v128a (local.get $st) (i32.const 5))
                             (array.get $v128a (local.get $rk) (i32.const 5))))
    (local.set $v6 (v128.xor (array.get $v128a (local.get $st) (i32.const 6))
                             (array.get $v128a (local.get $rk) (i32.const 6))))
    (local.set $v7 (v128.xor (array.get $v128a (local.get $st) (i32.const 7))
                             (array.get $v128a (local.get $rk) (i32.const 7))))
    (local.set $round (i32.const 1))
    (block $done (loop $rounds
      (br_if $done (i32.gt_u (local.get $round) (i32.const 14)))
      ;; SubBytes: one call, one gate network, all 128 bytes of the batch
      (call $sbox (local.get $v0) (local.get $v1) (local.get $v2)
                  (local.get $v3) (local.get $v4) (local.get $v5)
                  (local.get $v6) (local.get $v7) (local.get $sout))
      (local.set $v0 (array.get $v128a (local.get $sout) (i32.const 0)))
      (local.set $v1 (array.get $v128a (local.get $sout) (i32.const 1)))
      (local.set $v2 (array.get $v128a (local.get $sout) (i32.const 2)))
      (local.set $v3 (array.get $v128a (local.get $sout) (i32.const 3)))
      (local.set $v4 (array.get $v128a (local.get $sout) (i32.const 4)))
      (local.set $v5 (array.get $v128a (local.get $sout) (i32.const 5)))
      (local.set $v6 (array.get $v128a (local.get $sout) (i32.const 6)))
      (local.set $v7 (array.get $v128a (local.get $sout) (i32.const 7)))
      ;; ShiftRows: byte 4*c+r <- byte 4*((c+r) mod 4)+r, one shuffle/slice
      (local.set $v0 (i8x16.shuffle 0 5 10 15 4 9 14 3 8 13 2 7 12 1 6 11
        (local.get $v0) (local.get $v0)))
      (local.set $v1 (i8x16.shuffle 0 5 10 15 4 9 14 3 8 13 2 7 12 1 6 11
        (local.get $v1) (local.get $v1)))
      (local.set $v2 (i8x16.shuffle 0 5 10 15 4 9 14 3 8 13 2 7 12 1 6 11
        (local.get $v2) (local.get $v2)))
      (local.set $v3 (i8x16.shuffle 0 5 10 15 4 9 14 3 8 13 2 7 12 1 6 11
        (local.get $v3) (local.get $v3)))
      (local.set $v4 (i8x16.shuffle 0 5 10 15 4 9 14 3 8 13 2 7 12 1 6 11
        (local.get $v4) (local.get $v4)))
      (local.set $v5 (i8x16.shuffle 0 5 10 15 4 9 14 3 8 13 2 7 12 1 6 11
        (local.get $v5) (local.get $v5)))
      (local.set $v6 (i8x16.shuffle 0 5 10 15 4 9 14 3 8 13 2 7 12 1 6 11
        (local.get $v6) (local.get $v6)))
      (local.set $v7 (i8x16.shuffle 0 5 10 15 4 9 14 3 8 13 2 7 12 1 6 11
        (local.get $v7) (local.get $v7)))
      ;; MixColumns, rounds 1..13 only
      (if (i32.lt_u (local.get $round) (i32.const 14)) (then
        ;; per-column rotations rot1/rot2/rot3 of every slice (r0..r23),
        ;; t = a^rot1^rot2^rot3, u = a^rot1 (xtime input)
        (local.set $r0 (i8x16.shuffle 1 2 3 0 5 6 7 4 9 10 11 8 13 14 15 12
          (local.get $v0) (local.get $v0)))
        (local.set $r1 (i8x16.shuffle 2 3 0 1 6 7 4 5 10 11 8 9 14 15 12 13
          (local.get $v0) (local.get $v0)))
        (local.set $r2 (i8x16.shuffle 3 0 1 2 7 4 5 6 11 8 9 10 15 12 13 14
          (local.get $v0) (local.get $v0)))
        (local.set $t0 (v128.xor (local.get $v0)
          (v128.xor (v128.xor (local.get $r0) (local.get $r1))
                    (local.get $r2))))
        (local.set $u0 (v128.xor (local.get $v0) (local.get $r0)))
        (local.set $r3 (i8x16.shuffle 1 2 3 0 5 6 7 4 9 10 11 8 13 14 15 12
          (local.get $v1) (local.get $v1)))
        (local.set $r4 (i8x16.shuffle 2 3 0 1 6 7 4 5 10 11 8 9 14 15 12 13
          (local.get $v1) (local.get $v1)))
        (local.set $r5 (i8x16.shuffle 3 0 1 2 7 4 5 6 11 8 9 10 15 12 13 14
          (local.get $v1) (local.get $v1)))
        (local.set $t1 (v128.xor (local.get $v1)
          (v128.xor (v128.xor (local.get $r3) (local.get $r4))
                    (local.get $r5))))
        (local.set $u1 (v128.xor (local.get $v1) (local.get $r3)))
        (local.set $r6 (i8x16.shuffle 1 2 3 0 5 6 7 4 9 10 11 8 13 14 15 12
          (local.get $v2) (local.get $v2)))
        (local.set $r7 (i8x16.shuffle 2 3 0 1 6 7 4 5 10 11 8 9 14 15 12 13
          (local.get $v2) (local.get $v2)))
        (local.set $r8 (i8x16.shuffle 3 0 1 2 7 4 5 6 11 8 9 10 15 12 13 14
          (local.get $v2) (local.get $v2)))
        (local.set $t2 (v128.xor (local.get $v2)
          (v128.xor (v128.xor (local.get $r6) (local.get $r7))
                    (local.get $r8))))
        (local.set $u2 (v128.xor (local.get $v2) (local.get $r6)))
        (local.set $r9 (i8x16.shuffle 1 2 3 0 5 6 7 4 9 10 11 8 13 14 15 12
          (local.get $v3) (local.get $v3)))
        (local.set $r10 (i8x16.shuffle 2 3 0 1 6 7 4 5 10 11 8 9 14 15 12 13
          (local.get $v3) (local.get $v3)))
        (local.set $r11 (i8x16.shuffle 3 0 1 2 7 4 5 6 11 8 9 10 15 12 13 14
          (local.get $v3) (local.get $v3)))
        (local.set $t3 (v128.xor (local.get $v3)
          (v128.xor (v128.xor (local.get $r9) (local.get $r10))
                    (local.get $r11))))
        (local.set $u3 (v128.xor (local.get $v3) (local.get $r9)))
        (local.set $r12 (i8x16.shuffle 1 2 3 0 5 6 7 4 9 10 11 8 13 14 15 12
          (local.get $v4) (local.get $v4)))
        (local.set $r13 (i8x16.shuffle 2 3 0 1 6 7 4 5 10 11 8 9 14 15 12 13
          (local.get $v4) (local.get $v4)))
        (local.set $r14 (i8x16.shuffle 3 0 1 2 7 4 5 6 11 8 9 10 15 12 13 14
          (local.get $v4) (local.get $v4)))
        (local.set $t4 (v128.xor (local.get $v4)
          (v128.xor (v128.xor (local.get $r12) (local.get $r13))
                    (local.get $r14))))
        (local.set $u4 (v128.xor (local.get $v4) (local.get $r12)))
        (local.set $r15 (i8x16.shuffle 1 2 3 0 5 6 7 4 9 10 11 8 13 14 15 12
          (local.get $v5) (local.get $v5)))
        (local.set $r16 (i8x16.shuffle 2 3 0 1 6 7 4 5 10 11 8 9 14 15 12 13
          (local.get $v5) (local.get $v5)))
        (local.set $r17 (i8x16.shuffle 3 0 1 2 7 4 5 6 11 8 9 10 15 12 13 14
          (local.get $v5) (local.get $v5)))
        (local.set $t5 (v128.xor (local.get $v5)
          (v128.xor (v128.xor (local.get $r15) (local.get $r16))
                    (local.get $r17))))
        (local.set $u5 (v128.xor (local.get $v5) (local.get $r15)))
        (local.set $r18 (i8x16.shuffle 1 2 3 0 5 6 7 4 9 10 11 8 13 14 15 12
          (local.get $v6) (local.get $v6)))
        (local.set $r19 (i8x16.shuffle 2 3 0 1 6 7 4 5 10 11 8 9 14 15 12 13
          (local.get $v6) (local.get $v6)))
        (local.set $r20 (i8x16.shuffle 3 0 1 2 7 4 5 6 11 8 9 10 15 12 13 14
          (local.get $v6) (local.get $v6)))
        (local.set $t6 (v128.xor (local.get $v6)
          (v128.xor (v128.xor (local.get $r18) (local.get $r19))
                    (local.get $r20))))
        (local.set $u6 (v128.xor (local.get $v6) (local.get $r18)))
        (local.set $r21 (i8x16.shuffle 1 2 3 0 5 6 7 4 9 10 11 8 13 14 15 12
          (local.get $v7) (local.get $v7)))
        (local.set $r22 (i8x16.shuffle 2 3 0 1 6 7 4 5 10 11 8 9 14 15 12 13
          (local.get $v7) (local.get $v7)))
        (local.set $r23 (i8x16.shuffle 3 0 1 2 7 4 5 6 11 8 9 10 15 12 13 14
          (local.get $v7) (local.get $v7)))
        (local.set $t7 (v128.xor (local.get $v7)
          (v128.xor (v128.xor (local.get $r21) (local.get $r22))
                    (local.get $r23))))
        (local.set $u7 (v128.xor (local.get $v7) (local.get $r21)))
        ;; xtime across the bit planes: w0=u7, w1=u0^u7, w2=u1, w3=u2^u7,
        ;; w4=u3^u7, w5=u4, w6=u5, w7=u6
        (local.set $w0 (local.get $u7))
        (local.set $w1 (v128.xor (local.get $u0) (local.get $u7)))
        (local.set $w2 (local.get $u1))
        (local.set $w3 (v128.xor (local.get $u2) (local.get $u7)))
        (local.set $w4 (v128.xor (local.get $u3) (local.get $u7)))
        (local.set $w5 (local.get $u4))
        (local.set $w6 (local.get $u5))
        (local.set $w7 (local.get $u6))
        (local.set $v0 (v128.xor (v128.xor (local.get $v0) (local.get $t0))
                                 (local.get $w0)))
        (local.set $v1 (v128.xor (v128.xor (local.get $v1) (local.get $t1))
                                 (local.get $w1)))
        (local.set $v2 (v128.xor (v128.xor (local.get $v2) (local.get $t2))
                                 (local.get $w2)))
        (local.set $v3 (v128.xor (v128.xor (local.get $v3) (local.get $t3))
                                 (local.get $w3)))
        (local.set $v4 (v128.xor (v128.xor (local.get $v4) (local.get $t4))
                                 (local.get $w4)))
        (local.set $v5 (v128.xor (v128.xor (local.get $v5) (local.get $t5))
                                 (local.get $w5)))
        (local.set $v6 (v128.xor (v128.xor (local.get $v6) (local.get $t6))
                                 (local.get $w6)))
        (local.set $v7 (v128.xor (v128.xor (local.get $v7) (local.get $t7))
                                 (local.get $w7)))))
      ;; AddRoundKey round: rk[round*8 + b]
      (local.set $v0 (v128.xor (local.get $v0) (array.get $v128a
        (local.get $rk) (i32.add (i32.mul (local.get $round) (i32.const 8))
                                 (i32.const 0)))))
      (local.set $v1 (v128.xor (local.get $v1) (array.get $v128a
        (local.get $rk) (i32.add (i32.mul (local.get $round) (i32.const 8))
                                 (i32.const 1)))))
      (local.set $v2 (v128.xor (local.get $v2) (array.get $v128a
        (local.get $rk) (i32.add (i32.mul (local.get $round) (i32.const 8))
                                 (i32.const 2)))))
      (local.set $v3 (v128.xor (local.get $v3) (array.get $v128a
        (local.get $rk) (i32.add (i32.mul (local.get $round) (i32.const 8))
                                 (i32.const 3)))))
      (local.set $v4 (v128.xor (local.get $v4) (array.get $v128a
        (local.get $rk) (i32.add (i32.mul (local.get $round) (i32.const 8))
                                 (i32.const 4)))))
      (local.set $v5 (v128.xor (local.get $v5) (array.get $v128a
        (local.get $rk) (i32.add (i32.mul (local.get $round) (i32.const 8))
                                 (i32.const 5)))))
      (local.set $v6 (v128.xor (local.get $v6) (array.get $v128a
        (local.get $rk) (i32.add (i32.mul (local.get $round) (i32.const 8))
                                 (i32.const 6)))))
      (local.set $v7 (v128.xor (local.get $v7) (array.get $v128a
        (local.get $rk) (i32.add (i32.mul (local.get $round) (i32.const 8))
                                 (i32.const 7)))))
      (local.set $round (i32.add (local.get $round) (i32.const 1)))
      (br $rounds)))
    (array.set $v128a (local.get $st) (i32.const 0) (local.get $v0))
    (array.set $v128a (local.get $st) (i32.const 1) (local.get $v1))
    (array.set $v128a (local.get $st) (i32.const 2) (local.get $v2))
    (array.set $v128a (local.get $st) (i32.const 3) (local.get $v3))
    (array.set $v128a (local.get $st) (i32.const 4) (local.get $v4))
    (array.set $v128a (local.get $st) (i32.const 5) (local.get $v5))
    (array.set $v128a (local.get $st) (i32.const 6) (local.get $v6))
    (array.set $v128a (local.get $st) (i32.const 7) (local.get $v7)))

  ;; ---- ciphertext slices -> bytes, XOR src, write dst --------------------
  ;; Slice bits -> byte positions is the inverse 8x8 transpose of the counter
  ;; gather.  A v128 byte transpose of the 8 slice registers (3 levels of
  ;; unpack interleaving, 24 shuffles) yields, in register i, lane 0 = the
  ;; 8 blocks' ciphertext byte 2i and lane 1 = byte 2i+1; bit (8*blk + b) of
  ;; that word is bit b of block blk's byte, so transposing is exactly what
  ;; turns slice order into block order.  Then each block's two bytes at
  ;; 16*blk + 2i, +1 are read-xored-written.  $valid caps the tail group so a
  ;; partial last batch never touches the buffers.
  ;; $valid caps the tail group so a
  ;; partial last batch never touches the buffers; $n is the number of bytes
  ;; this group actually writes (the caller passes the remaining length), so a
  ;; tail block never reads src past its end either.
  (func $store_slices (param $st (ref $v128a)) (param $src (ref $bytes))
        (param $dst (ref $bytes)) (param $off i32) (param $n i32)
    (local $ta (ref $v128a))
    (local $lo i64) (local $hi i64) (local $i i32) (local $j i32)
    (local $a i32) (local $b i32) (local $idx i32) (local $p i32)
    (local.set $ta (array.new_default $v128a (i32.const 16)))
    ;; level 1 (byte interleave): ta[0..4) = lo halves, ta[4..8) = hi halves
    (array.set $v128a (local.get $ta) (i32.const 0)
      (i8x16.shuffle 0 16 1 17 2 18 3 19 4 20 5 21 6 22 7 23
        (array.get $v128a (local.get $st) (i32.const 0))
        (array.get $v128a (local.get $st) (i32.const 1))))
    (array.set $v128a (local.get $ta) (i32.const 1)
      (i8x16.shuffle 0 16 1 17 2 18 3 19 4 20 5 21 6 22 7 23
        (array.get $v128a (local.get $st) (i32.const 2))
        (array.get $v128a (local.get $st) (i32.const 3))))
    (array.set $v128a (local.get $ta) (i32.const 2)
      (i8x16.shuffle 0 16 1 17 2 18 3 19 4 20 5 21 6 22 7 23
        (array.get $v128a (local.get $st) (i32.const 4))
        (array.get $v128a (local.get $st) (i32.const 5))))
    (array.set $v128a (local.get $ta) (i32.const 3)
      (i8x16.shuffle 0 16 1 17 2 18 3 19 4 20 5 21 6 22 7 23
        (array.get $v128a (local.get $st) (i32.const 6))
        (array.get $v128a (local.get $st) (i32.const 7))))
    (array.set $v128a (local.get $ta) (i32.const 4)
      (i8x16.shuffle 8 24 9 25 10 26 11 27 12 28 13 29 14 30 15 31
        (array.get $v128a (local.get $st) (i32.const 0))
        (array.get $v128a (local.get $st) (i32.const 1))))
    (array.set $v128a (local.get $ta) (i32.const 5)
      (i8x16.shuffle 8 24 9 25 10 26 11 27 12 28 13 29 14 30 15 31
        (array.get $v128a (local.get $st) (i32.const 2))
        (array.get $v128a (local.get $st) (i32.const 3))))
    (array.set $v128a (local.get $ta) (i32.const 6)
      (i8x16.shuffle 8 24 9 25 10 26 11 27 12 28 13 29 14 30 15 31
        (array.get $v128a (local.get $st) (i32.const 4))
        (array.get $v128a (local.get $st) (i32.const 5))))
    (array.set $v128a (local.get $ta) (i32.const 7)
      (i8x16.shuffle 8 24 9 25 10 26 11 27 12 28 13 29 14 30 15 31
        (array.get $v128a (local.get $st) (i32.const 6))
        (array.get $v128a (local.get $st) (i32.const 7))))
    ;; level 2 (word interleave)
    (array.set $v128a (local.get $ta) (i32.const 8)
      (i8x16.shuffle 0 1 16 17 2 3 18 19 4 5 20 21 6 7 22 23
        (array.get $v128a (local.get $ta) (i32.const 0))
        (array.get $v128a (local.get $ta) (i32.const 1))))
    (array.set $v128a (local.get $ta) (i32.const 9)
      (i8x16.shuffle 8 9 24 25 10 11 26 27 12 13 28 29 14 15 30 31
        (array.get $v128a (local.get $ta) (i32.const 0))
        (array.get $v128a (local.get $ta) (i32.const 1))))
    (array.set $v128a (local.get $ta) (i32.const 10)
      (i8x16.shuffle 0 1 16 17 2 3 18 19 4 5 20 21 6 7 22 23
        (array.get $v128a (local.get $ta) (i32.const 2))
        (array.get $v128a (local.get $ta) (i32.const 3))))
    (array.set $v128a (local.get $ta) (i32.const 11)
      (i8x16.shuffle 8 9 24 25 10 11 26 27 12 13 28 29 14 15 30 31
        (array.get $v128a (local.get $ta) (i32.const 2))
        (array.get $v128a (local.get $ta) (i32.const 3))))
    (array.set $v128a (local.get $ta) (i32.const 12)
      (i8x16.shuffle 0 1 16 17 2 3 18 19 4 5 20 21 6 7 22 23
        (array.get $v128a (local.get $ta) (i32.const 4))
        (array.get $v128a (local.get $ta) (i32.const 5))))
    (array.set $v128a (local.get $ta) (i32.const 13)
      (i8x16.shuffle 8 9 24 25 10 11 26 27 12 13 28 29 14 15 30 31
        (array.get $v128a (local.get $ta) (i32.const 4))
        (array.get $v128a (local.get $ta) (i32.const 5))))
    (array.set $v128a (local.get $ta) (i32.const 14)
      (i8x16.shuffle 0 1 16 17 2 3 18 19 4 5 20 21 6 7 22 23
        (array.get $v128a (local.get $ta) (i32.const 6))
        (array.get $v128a (local.get $ta) (i32.const 7))))
    (array.set $v128a (local.get $ta) (i32.const 15)
      (i8x16.shuffle 8 9 24 25 10 11 26 27 12 13 28 29 14 15 30 31
        (array.get $v128a (local.get $ta) (i32.const 6))
        (array.get $v128a (local.get $ta) (i32.const 7))))
    ;; level 3 (double-word interleave): results back into ta[0..8)
    (array.set $v128a (local.get $ta) (i32.const 0)
      (i8x16.shuffle 0 1 2 3 16 17 18 19 4 5 6 7 20 21 22 23
        (array.get $v128a (local.get $ta) (i32.const 8))
        (array.get $v128a (local.get $ta) (i32.const 10))))
    (array.set $v128a (local.get $ta) (i32.const 1)
      (i8x16.shuffle 8 9 10 11 24 25 26 27 12 13 14 15 28 29 30 31
        (array.get $v128a (local.get $ta) (i32.const 8))
        (array.get $v128a (local.get $ta) (i32.const 10))))
    (array.set $v128a (local.get $ta) (i32.const 2)
      (i8x16.shuffle 0 1 2 3 16 17 18 19 4 5 6 7 20 21 22 23
        (array.get $v128a (local.get $ta) (i32.const 9))
        (array.get $v128a (local.get $ta) (i32.const 11))))
    (array.set $v128a (local.get $ta) (i32.const 3)
      (i8x16.shuffle 8 9 10 11 24 25 26 27 12 13 14 15 28 29 30 31
        (array.get $v128a (local.get $ta) (i32.const 9))
        (array.get $v128a (local.get $ta) (i32.const 11))))
    (array.set $v128a (local.get $ta) (i32.const 4)
      (i8x16.shuffle 0 1 2 3 16 17 18 19 4 5 6 7 20 21 22 23
        (array.get $v128a (local.get $ta) (i32.const 12))
        (array.get $v128a (local.get $ta) (i32.const 14))))
    (array.set $v128a (local.get $ta) (i32.const 5)
      (i8x16.shuffle 8 9 10 11 24 25 26 27 12 13 14 15 28 29 30 31
        (array.get $v128a (local.get $ta) (i32.const 12))
        (array.get $v128a (local.get $ta) (i32.const 14))))
    (array.set $v128a (local.get $ta) (i32.const 6)
      (i8x16.shuffle 0 1 2 3 16 17 18 19 4 5 6 7 20 21 22 23
        (array.get $v128a (local.get $ta) (i32.const 13))
        (array.get $v128a (local.get $ta) (i32.const 15))))
    (array.set $v128a (local.get $ta) (i32.const 7)
      (i8x16.shuffle 8 9 10 11 24 25 26 27 12 13 14 15 28 29 30 31
        (array.get $v128a (local.get $ta) (i32.const 13))
        (array.get $v128a (local.get $ta) (i32.const 15))))
    ;; The 24-shuffle network transposes bytes (slice registers <-> byte
    ;; positions); what is still needed is the 8x8 BIT transpose inside every
    ;; column word, which is the same $transpose8 as the counter gather: after
    ;; it, byte blk of a column word is block blk's ciphertext byte.
    (local.set $i (i32.const 0))
    (block $dt (loop $lt
      (br_if $dt (i32.ge_u (local.get $i) (i32.const 8)))
      (array.set $v128a (local.get $ta) (local.get $i)
        (call $transpose8
          (array.get $v128a (local.get $ta) (local.get $i))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $lt)))
    ;; store: register i, lane 0 = byte 2i, lane 1 = byte 2i+1, all 8 blocks
    (local.set $i (i32.const 0))
    (block $di (loop $li
      (br_if $di (i32.ge_u (local.get $i) (i32.const 8)))
      (local.set $lo (i64x2.extract_lane 0
        (array.get $v128a (local.get $ta) (local.get $i))))
      (local.set $hi (i64x2.extract_lane 1
        (array.get $v128a (local.get $ta) (local.get $i))))
      (local.set $j (i32.const 0))
      (block $dj (loop $lj
        (br_if $dj (i32.ge_u (local.get $j) (i32.const 8)))
        (local.set $p (i32.add (i32.mul (local.get $j) (i32.const 16))
                               (i32.mul (local.get $i) (i32.const 2))))
        (local.set $idx (i32.add (local.get $off) (local.get $p)))
        (local.set $a (i32.and (i32.wrap_i64 (i64.shr_u (local.get $lo)
          (i64.shl (i64.extend_i32_u (local.get $j)) (i64.const 3))))
          (i32.const 0xFF)))
        (local.set $b (i32.and (i32.wrap_i64 (i64.shr_u (local.get $hi)
          (i64.shl (i64.extend_i32_u (local.get $j)) (i64.const 3))))
          (i32.const 0xFF)))
        (if (i32.lt_u (local.get $p) (local.get $n))
          (then (array.set $bytes (local.get $dst) (local.get $idx)
            (i32.xor (array.get_u $bytes (local.get $src) (local.get $idx))
                     (local.get $a)))))
        (if (i32.lt_u (i32.add (local.get $p) (i32.const 1)) (local.get $n))
          (then (array.set $bytes (local.get $dst)
            (i32.add (local.get $idx) (i32.const 1))
            (i32.xor (array.get_u $bytes (local.get $src)
                                 (i32.add (local.get $idx) (i32.const 1)))
                     (local.get $b)))))
        (local.set $j (i32.add (local.get $j) (i32.const 1)))
        (br $lj)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $li))))

  ;; ---- fine-grained 128-bit operations ----------------------------------
  ;; Every operand half crosses as a boxed int64 and every result is one half,
  ;; because a v128 cannot be an OCaml value (docs/NMSIMD.md §4).  The OCaml
  ;; backend keeps {lo; hi} and calls the two halves; these are one hardware
  ;; instruction each, which is why the API exists at all.
  (func $op_logand (param $a0 (ref eq)) (param $a1 (ref eq))
        (param $b0 (ref eq)) (param $b1 (ref eq)) (result v128)
    (v128.and (call $mk (call $ld (local.get $a0)) (call $ld (local.get $a1)))
              (call $mk (call $ld (local.get $b0)) (call $ld (local.get $b1)))))
  (func $op_logor (param $a0 (ref eq)) (param $a1 (ref eq))
        (param $b0 (ref eq)) (param $b1 (ref eq)) (result v128)
    (v128.or (call $mk (call $ld (local.get $a0)) (call $ld (local.get $a1)))
             (call $mk (call $ld (local.get $b0)) (call $ld (local.get $b1)))))
  (func $op_logxor (param $a0 (ref eq)) (param $a1 (ref eq))
        (param $b0 (ref eq)) (param $b1 (ref eq)) (result v128)
    (v128.xor (call $mk (call $ld (local.get $a0)) (call $ld (local.get $a1)))
              (call $mk (call $ld (local.get $b0)) (call $ld (local.get $b1)))))
  (func $op_logandnot (param $a0 (ref eq)) (param $a1 (ref eq))
        (param $b0 (ref eq)) (param $b1 (ref eq)) (result v128)
    (v128.andnot (call $mk (call $ld (local.get $a0)) (call $ld (local.get $a1)))
                 (call $mk (call $ld (local.get $b0)) (call $ld (local.get $b1)))))
  (func $op_lognot (param $a0 (ref eq)) (param $a1 (ref eq)) (result v128)
    (v128.not (call $mk (call $ld (local.get $a0)) (call $ld (local.get $a1)))))
  ;; v128.bitselect v1 v2 v3 = (v1 & v3) | (v2 & ~v3): the mask is the THIRD
  ;; operand.  The OCaml API is [bitselect mask a b] and the external passes
  ;; (mask_lo, mask_hi, a_lo, a_hi, b_lo, b_hi), so the operands are (a, b, mask).
  (func $op_bitselect (param $m0 (ref eq)) (param $m1 (ref eq))
        (param $x0 (ref eq)) (param $x1 (ref eq))
        (param $y0 (ref eq)) (param $y1 (ref eq)) (result v128)
    (v128.bitselect
      (call $mk (call $ld (local.get $x0)) (call $ld (local.get $x1)))
      (call $mk (call $ld (local.get $y0)) (call $ld (local.get $y1)))
      (call $mk (call $ld (local.get $m0)) (call $ld (local.get $m1)))))
  (func $op_add32 (param $a0 (ref eq)) (param $a1 (ref eq))
        (param $b0 (ref eq)) (param $b1 (ref eq)) (result v128)
    (i32x4.add (call $mk (call $ld (local.get $a0)) (call $ld (local.get $a1)))
               (call $mk (call $ld (local.get $b0)) (call $ld (local.get $b1)))))
  (func $op_sub32 (param $a0 (ref eq)) (param $a1 (ref eq))
        (param $b0 (ref eq)) (param $b1 (ref eq)) (result v128)
    (i32x4.sub (call $mk (call $ld (local.get $a0)) (call $ld (local.get $a1)))
               (call $mk (call $ld (local.get $b0)) (call $ld (local.get $b1)))))
  (func $op_cmpeq32 (param $a0 (ref eq)) (param $a1 (ref eq))
        (param $b0 (ref eq)) (param $b1 (ref eq)) (result v128)
    (i32x4.eq (call $mk (call $ld (local.get $a0)) (call $ld (local.get $a1)))
              (call $mk (call $ld (local.get $b0)) (call $ld (local.get $b1)))))
  (func $op_add8 (param $a0 (ref eq)) (param $a1 (ref eq))
        (param $b0 (ref eq)) (param $b1 (ref eq)) (result v128)
    (i8x16.add (call $mk (call $ld (local.get $a0)) (call $ld (local.get $a1)))
               (call $mk (call $ld (local.get $b0)) (call $ld (local.get $b1)))))
  (func $op_shl32 (param $a0 (ref eq)) (param $a1 (ref eq))
        (param $k (ref eq)) (result v128)
    (i32x4.shl (call $mk (call $ld (local.get $a0)) (call $ld (local.get $a1)))
               (call $i31 (local.get $k))))
  (func $op_shr32 (param $a0 (ref eq)) (param $a1 (ref eq))
        (param $k (ref eq)) (result v128)
    (i32x4.shr_u (call $mk (call $ld (local.get $a0)) (call $ld (local.get $a1)))
                 (call $i31 (local.get $k))))

  (func (export "caml_nmsimd_v128_logand_lo") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq))
    (call $caml_copy_int64 (i64x2.extract_lane 0
      (call $op_logand (local.get $a0) (local.get $a1)
                       (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_logand_hi") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq))
    (call $caml_copy_int64 (i64x2.extract_lane 1
      (call $op_logand (local.get $a0) (local.get $a1)
                       (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_logor_lo") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq))
    (call $caml_copy_int64 (i64x2.extract_lane 0
      (call $op_logor (local.get $a0) (local.get $a1)
                      (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_logor_hi") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq))
    (call $caml_copy_int64 (i64x2.extract_lane 1
      (call $op_logor (local.get $a0) (local.get $a1)
                      (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_logxor_lo") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq))
    (call $caml_copy_int64 (i64x2.extract_lane 0
      (call $op_logxor (local.get $a0) (local.get $a1)
                       (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_logxor_hi") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq))
    (call $caml_copy_int64 (i64x2.extract_lane 1
      (call $op_logxor (local.get $a0) (local.get $a1)
                       (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_logandnot_lo") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq))
    (call $caml_copy_int64 (i64x2.extract_lane 0
      (call $op_logandnot (local.get $a0) (local.get $a1)
                          (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_logandnot_hi") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq))
    (call $caml_copy_int64 (i64x2.extract_lane 1
      (call $op_logandnot (local.get $a0) (local.get $a1)
                          (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_lognot_lo") (param $a0 (ref eq)) (param $a1 (ref eq)) (result (ref eq))
    (call $caml_copy_int64 (i64x2.extract_lane 0
      (call $op_lognot (local.get $a0) (local.get $a1)))))
  (func (export "caml_nmsimd_v128_lognot_hi") (param $a0 (ref eq)) (param $a1 (ref eq)) (result (ref eq))
    (call $caml_copy_int64 (i64x2.extract_lane 1
      (call $op_lognot (local.get $a0) (local.get $a1)))))
  (func (export "caml_nmsimd_v128_bitselect_lo") (param $m0 (ref eq)) (param $m1 (ref eq)) (param $x0 (ref eq)) (param $x1 (ref eq)) (param $y0 (ref eq)) (param $y1 (ref eq)) (result (ref eq))
    (call $caml_copy_int64 (i64x2.extract_lane 0
      (call $op_bitselect (local.get $m0) (local.get $m1)
        (local.get $x0) (local.get $x1) (local.get $y0) (local.get $y1)))))
  (func (export "caml_nmsimd_v128_bitselect_hi") (param $m0 (ref eq)) (param $m1 (ref eq)) (param $x0 (ref eq)) (param $x1 (ref eq)) (param $y0 (ref eq)) (param $y1 (ref eq)) (result (ref eq))
    (call $caml_copy_int64 (i64x2.extract_lane 1
      (call $op_bitselect (local.get $m0) (local.get $m1)
        (local.get $x0) (local.get $x1) (local.get $y0) (local.get $y1)))))
  (func (export "caml_nmsimd_v128_add32_lo") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq))
    (call $caml_copy_int64 (i64x2.extract_lane 0
      (call $op_add32 (local.get $a0) (local.get $a1)
                      (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_add32_hi") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq))
    (call $caml_copy_int64 (i64x2.extract_lane 1
      (call $op_add32 (local.get $a0) (local.get $a1)
                      (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_sub32_lo") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq))
    (call $caml_copy_int64 (i64x2.extract_lane 0
      (call $op_sub32 (local.get $a0) (local.get $a1)
                      (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_sub32_hi") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq))
    (call $caml_copy_int64 (i64x2.extract_lane 1
      (call $op_sub32 (local.get $a0) (local.get $a1)
                      (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_cmpeq32_lo") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq))
    (call $caml_copy_int64 (i64x2.extract_lane 0
      (call $op_cmpeq32 (local.get $a0) (local.get $a1)
                        (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_cmpeq32_hi") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq))
    (call $caml_copy_int64 (i64x2.extract_lane 1
      (call $op_cmpeq32 (local.get $a0) (local.get $a1)
                        (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_add8_lo") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq))
    (call $caml_copy_int64 (i64x2.extract_lane 0
      (call $op_add8 (local.get $a0) (local.get $a1)
                     (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_add8_hi") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq))
    (call $caml_copy_int64 (i64x2.extract_lane 1
      (call $op_add8 (local.get $a0) (local.get $a1)
                     (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_shl32_lo") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $k (ref eq)) (result (ref eq))
    (call $caml_copy_int64 (i64x2.extract_lane 0
      (call $op_shl32 (local.get $a0) (local.get $a1) (local.get $k)))))
  (func (export "caml_nmsimd_v128_shl32_hi") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $k (ref eq)) (result (ref eq))
    (call $caml_copy_int64 (i64x2.extract_lane 1
      (call $op_shl32 (local.get $a0) (local.get $a1) (local.get $k)))))
  (func (export "caml_nmsimd_v128_shr32_lo") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $k (ref eq)) (result (ref eq))
    (call $caml_copy_int64 (i64x2.extract_lane 0
      (call $op_shr32 (local.get $a0) (local.get $a1) (local.get $k)))))
  (func (export "caml_nmsimd_v128_shr32_hi") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $k (ref eq)) (result (ref eq))
    (call $caml_copy_int64 (i64x2.extract_lane 1
      (call $op_shr32 (local.get $a0) (local.get $a1) (local.get $k)))))
  (func (export "caml_nmsimd_v128_extract32_i32") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $i (ref eq)) (result (ref eq))
    (local $v v128) (local $k i32)
    (local.set $v (call $mk (call $ld (local.get $a0))
                            (call $ld (local.get $a1))))
    (local.set $k (call $i31 (local.get $i)))
    (call $caml_copy_int32
      (if (result i32) (i32.eqz (local.get $k))
        (then (i32x4.extract_lane 0 (local.get $v)))
        (else (if (result i32) (i32.eq (local.get $k) (i32.const 1))
          (then (i32x4.extract_lane 1 (local.get $v)))
          (else (if (result i32) (i32.eq (local.get $k) (i32.const 2))
            (then (i32x4.extract_lane 2 (local.get $v)))
            (else (i32x4.extract_lane 3 (local.get $v))))))))))
  ;; byte shuffle: a general permutation, so the index vector is built at
  ;; runtime and applied with i8x16.swizzle (i8x16.shuffle needs literals).
  (func $shuf8 (param $a0 (ref eq)) (param $a1 (ref eq))
        (param $i0 i32) (param $i1 i32) (param $i2 i32) (param $i3 i32)
        (param $i4 i32) (param $i5 i32) (param $i6 i32) (param $i7 i32)
        (param $i8 i32) (param $i9 i32) (param $i10 i32) (param $i11 i32)
        (param $i12 i32) (param $i13 i32) (param $i14 i32) (param $i15 i32)
        (result v128)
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
    (i8x16.swizzle (call $mk (call $ld (local.get $a0))
                             (call $ld (local.get $a1)))
                   (local.get $idx)))
  (func (export "caml_nmsimd_v128_shuffle8_lo") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $i0 (ref eq)) (param $i1 (ref eq)) (param $i2 (ref eq)) (param $i3 (ref eq)) (param $i4 (ref eq)) (param $i5 (ref eq)) (param $i6 (ref eq)) (param $i7 (ref eq)) (param $i8 (ref eq)) (param $i9 (ref eq)) (param $i10 (ref eq)) (param $i11 (ref eq)) (param $i12 (ref eq)) (param $i13 (ref eq)) (param $i14 (ref eq)) (param $i15 (ref eq)) (result (ref eq))
    (call $caml_copy_int64 (i64x2.extract_lane 0
      (call $shuf8 (local.get $a0) (local.get $a1)
        (call $i31 (local.get $i0)) (call $i31 (local.get $i1))
        (call $i31 (local.get $i2)) (call $i31 (local.get $i3))
        (call $i31 (local.get $i4)) (call $i31 (local.get $i5))
        (call $i31 (local.get $i6)) (call $i31 (local.get $i7))
        (call $i31 (local.get $i8)) (call $i31 (local.get $i9))
        (call $i31 (local.get $i10)) (call $i31 (local.get $i11))
        (call $i31 (local.get $i12)) (call $i31 (local.get $i13))
        (call $i31 (local.get $i14)) (call $i31 (local.get $i15))))))
  (func (export "caml_nmsimd_v128_shuffle8_hi") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $i0 (ref eq)) (param $i1 (ref eq)) (param $i2 (ref eq)) (param $i3 (ref eq)) (param $i4 (ref eq)) (param $i5 (ref eq)) (param $i6 (ref eq)) (param $i7 (ref eq)) (param $i8 (ref eq)) (param $i9 (ref eq)) (param $i10 (ref eq)) (param $i11 (ref eq)) (param $i12 (ref eq)) (param $i13 (ref eq)) (param $i14 (ref eq)) (param $i15 (ref eq)) (result (ref eq))
    (call $caml_copy_int64 (i64x2.extract_lane 1
      (call $shuf8 (local.get $a0) (local.get $a1)
        (call $i31 (local.get $i0)) (call $i31 (local.get $i1))
        (call $i31 (local.get $i2)) (call $i31 (local.get $i3))
        (call $i31 (local.get $i4)) (call $i31 (local.get $i5))
        (call $i31 (local.get $i6)) (call $i31 (local.get $i7))
        (call $i31 (local.get $i8)) (call $i31 (local.get $i9))
        (call $i31 (local.get $i10)) (call $i31 (local.get $i11))
        (call $i31 (local.get $i12)) (call $i31 (local.get $i13))
        (call $i31 (local.get $i14)) (call $i31 (local.get $i15))))))

  ;; ---- ABI-shape selftest exports (scripts/build-nmsimd-wat.sh) ---------
  ;; One export per operation shape the ABI must support.  They are not part of
  ;; the OCaml-facing API: they keep the link+run smoke test proving, on the
  ;; real artifact toolchain, that `(ref eq)` parameters link, that OCaml ints
  ;; arrive as i31 and go back as i31, that a $bytes array can be read in
  ;; place, and that a 128-bit value round trips through Int64_val ->
  ;; caml_copy_int64.
  (func (export "caml_nmsimd_abi_ident") (param $x (ref eq)) (result (ref eq))
    (local.get $x))
  (func (export "caml_nmsimd_abi_add") (param $a (ref eq)) (param $b (ref eq))
        (result (ref eq))
    (call $v31 (i32.add (call $i31 (local.get $a))
                       (call $i31 (local.get $b)))))
  (func (export "caml_nmsimd_abi_blen") (param $b (ref eq)) (result (ref eq))
    (call $v31 (array.len (ref.cast (ref $bytes) (local.get $b)))))
  (func (export "caml_nmsimd_abi_bget") (param $b (ref eq)) (param $i (ref eq))
        (result (ref eq))
    (call $v31
      (array.get_u $bytes (ref.cast (ref $bytes) (local.get $b))
        (call $i31 (local.get $i)))))
  (func (export "caml_nmsimd_abi_i64x2") (param $x (ref eq)) (result (ref eq))
    (local $v v128)
    (local.set $v (i64x2.splat (call $ld (local.get $x))))
    (call $caml_copy_int64
      (i64.or (i64x2.extract_lane 0 (local.get $v))
              (i64.sub (i64x2.extract_lane 1 (local.get $v))
                       (i64x2.extract_lane 1 (local.get $v))))))

  ;; The AES S-box on four bytes at once (the key schedule's SubWord): the
  ;; eight plane vectors carry bit p of each of the four bytes in bit positions
  ;; 0..3, the network runs once, and the planes are folded back (byte j = bits
  ;; j of the eight output planes).  Also round-trips an OCaml int32 through
  ;; Int32_val / caml_copy_int32.  This is the S-box oracle the wasm test
  ;; sweeps over all 256 values.
  (func $subword4 (param $w i32) (result i32)
    (local $u0 v128) (local $u1 v128) (local $u2 v128) (local $u3 v128)
    (local $u4 v128) (local $u5 v128) (local $u6 v128) (local $u7 v128)
    (local $out (ref $v128a)) (local $res i32) (local $j i32) (local $p i32)
    (local.set $out (array.new_default $v128a (i32.const 8)))
    (local.set $u0 (i64x2.splat (i64.extend_i32_u
      (i32.or (i32.or (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 0)) (i32.const 1)) (i32.const 0))
                      (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 8)) (i32.const 1)) (i32.const 1)))
              (i32.or (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 16)) (i32.const 1)) (i32.const 2))
                      (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 24)) (i32.const 1)) (i32.const 3)))))))
    (local.set $u1 (i64x2.splat (i64.extend_i32_u
      (i32.or (i32.or (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 1)) (i32.const 1)) (i32.const 0))
                      (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 9)) (i32.const 1)) (i32.const 1)))
              (i32.or (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 17)) (i32.const 1)) (i32.const 2))
                      (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 25)) (i32.const 1)) (i32.const 3)))))))
    (local.set $u2 (i64x2.splat (i64.extend_i32_u
      (i32.or (i32.or (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 2)) (i32.const 1)) (i32.const 0))
                      (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 10)) (i32.const 1)) (i32.const 1)))
              (i32.or (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 18)) (i32.const 1)) (i32.const 2))
                      (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 26)) (i32.const 1)) (i32.const 3)))))))
    (local.set $u3 (i64x2.splat (i64.extend_i32_u
      (i32.or (i32.or (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 3)) (i32.const 1)) (i32.const 0))
                      (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 11)) (i32.const 1)) (i32.const 1)))
              (i32.or (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 19)) (i32.const 1)) (i32.const 2))
                      (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 27)) (i32.const 1)) (i32.const 3)))))))
    (local.set $u4 (i64x2.splat (i64.extend_i32_u
      (i32.or (i32.or (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 4)) (i32.const 1)) (i32.const 0))
                      (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 12)) (i32.const 1)) (i32.const 1)))
              (i32.or (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 20)) (i32.const 1)) (i32.const 2))
                      (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 28)) (i32.const 1)) (i32.const 3)))))))
    (local.set $u5 (i64x2.splat (i64.extend_i32_u
      (i32.or (i32.or (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 5)) (i32.const 1)) (i32.const 0))
                      (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 13)) (i32.const 1)) (i32.const 1)))
              (i32.or (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 21)) (i32.const 1)) (i32.const 2))
                      (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 29)) (i32.const 1)) (i32.const 3)))))))
    (local.set $u6 (i64x2.splat (i64.extend_i32_u
      (i32.or (i32.or (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 6)) (i32.const 1)) (i32.const 0))
                      (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 14)) (i32.const 1)) (i32.const 1)))
              (i32.or (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 22)) (i32.const 1)) (i32.const 2))
                      (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 30)) (i32.const 1)) (i32.const 3)))))))
    (local.set $u7 (i64x2.splat (i64.extend_i32_u
      (i32.or (i32.or (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 7)) (i32.const 1)) (i32.const 0))
                      (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 15)) (i32.const 1)) (i32.const 1)))
              (i32.or (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 23)) (i32.const 1)) (i32.const 2))
                      (i32.shl (i32.and (i32.shr_u (local.get $w) (i32.const 31)) (i32.const 1)) (i32.const 3)))))))
    (call $sbox (local.get $u0) (local.get $u1) (local.get $u2) (local.get $u3)
                (local.get $u4) (local.get $u5) (local.get $u6) (local.get $u7)
                (local.get $out))
    (local.set $res (i32.const 0))
    (local.set $j (i32.const 0))
    (block $dj (loop $lj
      (br_if $dj (i32.ge_u (local.get $j) (i32.const 4)))
      (local.set $p (i32.const 0))
      (block $dp (loop $lp
        (br_if $dp (i32.ge_u (local.get $p) (i32.const 8)))
        (local.set $res (i32.or (local.get $res)
          (i32.shl
            (i32.and (i32.shr_u
              (i32.wrap_i64 (i64x2.extract_lane 0
                (array.get $v128a (local.get $out) (local.get $p))))
              (local.get $j)) (i32.const 1))
            (i32.add (i32.mul (local.get $j) (i32.const 8)) (local.get $p)))))
        (local.set $p (i32.add (local.get $p) (i32.const 1)))
        (br $lp)))
      (local.set $j (i32.add (local.get $j) (i32.const 1)))
      (br $lj)))
    (local.get $res))
  (func (export "caml_nmsimd_abi_subword4") (param $x (ref eq)) (result (ref eq))
    (call $caml_copy_int32
      (call $subword4 (call $Int32_val (local.get $x)))))

  ;; ---- round-key blob -> 120 v128 slices -------------------------------
  ;; The blob is 15 rounds x 8 slices x 16 bytes (layout in the header).  One
  ;; pass per call; the slice array is indexed by round and slice in the round
  ;; loop, so the 14 rounds need no unrolled key fetch.
  (func $load_round_keys (param $b (ref $bytes)) (result (ref $v128a))
    (local $rk (ref $v128a)) (local $i i32) (local $j i32) (local $o i32)
    (local $lo i64) (local $hi i64)
    (local.set $rk (array.new_default $v128a (i32.const 120)))
    (local.set $i (i32.const 0))
    (block $drk (loop $lrk
      (br_if $drk (i32.ge_u (local.get $i) (i32.const 120)))
      (local.set $o (i32.mul (local.get $i) (i32.const 16)))
      (local.set $lo (i64.const 0))
      (local.set $hi (i64.const 0))
      (local.set $j (i32.const 0))
      (block $drj (loop $lrj
        (br_if $drj (i32.ge_u (local.get $j) (i32.const 8)))
        (local.set $lo (i64.or (local.get $lo)
          (i64.shl (i64.extend_i32_u (array.get_u $bytes (local.get $b)
            (i32.add (local.get $o) (local.get $j))))
            (i64.mul (i64.extend_i32_u (local.get $j)) (i64.const 8)))))
        (local.set $hi (i64.or (local.get $hi)
          (i64.shl (i64.extend_i32_u (array.get_u $bytes (local.get $b)
            (i32.add (local.get $o) (i32.add (local.get $j) (i32.const 8)))))
            (i64.mul (i64.extend_i32_u (local.get $j)) (i64.const 8)))))
        (local.set $j (i32.add (local.get $j) (i32.const 1)))
        (br $lrj)))
      (array.set $v128a (local.get $rk) (local.get $i)
        (call $mk (local.get $lo) (local.get $hi)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $lrk)))
    (local.get $rk))

;; ---- nonce bases: the constant part of every slice, once per call ------
  ;; J0 = iv (nonce || 00000001); the counter bytes 12..15 are rewritten per
  ;; group, so only iv[0..11] is read here.  For slice b and byte position k,
  ;; the byte is 0xFF iff bit b of iv[k] is set - all 8 blocks share it, so
  ;; the byte is a full mask.  expand_b(w) = ((w >> b) & 0x0101..) * 0xFF
  ;; turns the b-th bit of each byte into a whole 0xFF byte.
  (func $nonce_bases (param $ia (ref $bytes)) (result (ref $v128a))
    (local $bases (ref $v128a)) (local $j i32)
    (local $nlo i64) (local $nhi i64)
    (local.set $bases (array.new_default $v128a (i32.const 8)))
    (local.set $nlo (i64.const 0))
    (local.set $nhi (i64.const 0))
    (local.set $j (i32.const 0))
    (block $dn (loop $ln
      (br_if $dn (i32.ge_u (local.get $j) (i32.const 8)))
      (local.set $nlo (i64.or (local.get $nlo)
        (i64.shl (i64.extend_i32_u (array.get_u $bytes (local.get $ia)
          (local.get $j)))
          (i64.mul (i64.extend_i32_u (local.get $j)) (i64.const 8)))))
      (if (i32.lt_u (local.get $j) (i32.const 4))
        (then (local.set $nhi (i64.or (local.get $nhi)
          (i64.shl (i64.extend_i32_u (array.get_u $bytes (local.get $ia)
            (i32.add (local.get $j) (i32.const 8))))
            (i64.mul (i64.extend_i32_u (local.get $j)) (i64.const 8)))))))
      (local.set $j (i32.add (local.get $j) (i32.const 1)))
      (br $ln)))
    (array.set $v128a (local.get $bases) (i32.const 0) (call $mk
      (i64.mul (i64.and (i64.shr_u (local.get $nlo) (i64.const 0))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))
      (i64.mul (i64.and (i64.shr_u (local.get $nhi) (i64.const 0))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))))
    (array.set $v128a (local.get $bases) (i32.const 1) (call $mk
      (i64.mul (i64.and (i64.shr_u (local.get $nlo) (i64.const 1))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))
      (i64.mul (i64.and (i64.shr_u (local.get $nhi) (i64.const 1))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))))
    (array.set $v128a (local.get $bases) (i32.const 2) (call $mk
      (i64.mul (i64.and (i64.shr_u (local.get $nlo) (i64.const 2))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))
      (i64.mul (i64.and (i64.shr_u (local.get $nhi) (i64.const 2))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))))
    (array.set $v128a (local.get $bases) (i32.const 3) (call $mk
      (i64.mul (i64.and (i64.shr_u (local.get $nlo) (i64.const 3))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))
      (i64.mul (i64.and (i64.shr_u (local.get $nhi) (i64.const 3))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))))
    (array.set $v128a (local.get $bases) (i32.const 4) (call $mk
      (i64.mul (i64.and (i64.shr_u (local.get $nlo) (i64.const 4))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))
      (i64.mul (i64.and (i64.shr_u (local.get $nhi) (i64.const 4))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))))
    (array.set $v128a (local.get $bases) (i32.const 5) (call $mk
      (i64.mul (i64.and (i64.shr_u (local.get $nlo) (i64.const 5))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))
      (i64.mul (i64.and (i64.shr_u (local.get $nhi) (i64.const 5))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))))
    (array.set $v128a (local.get $bases) (i32.const 6) (call $mk
      (i64.mul (i64.and (i64.shr_u (local.get $nlo) (i64.const 6))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))
      (i64.mul (i64.and (i64.shr_u (local.get $nhi) (i64.const 6))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))))
    (array.set $v128a (local.get $bases) (i32.const 7) (call $mk
      (i64.mul (i64.and (i64.shr_u (local.get $nlo) (i64.const 7))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))
      (i64.mul (i64.and (i64.shr_u (local.get $nhi) (i64.const 7))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))))
    (local.get $bases))

  ;; ---- counter slices for one group of 8 blocks --------------------------
  ;; The counters are c0..c0+7.  For byte position k = 12..15 the byte of
  ;; block j is byte (15-k) of the little-endian u32 lane j, so two
  ;; i8x16.shuffles gather the 16 counter bytes into two v128 (lane 0 = byte
  ;; 12, lane 1 = byte 13, then 14/15) and one transpose8 each turns the
  ;; block-index bits into slice order.  st[0..8) receives the 8 slices.
  (func $counter_group (param $bases (ref $v128a)) (param $c0 i32)
        (param $st (ref $v128a))
    (local $cL v128) (local $cH v128) (local $p1 v128) (local $p2 v128)
    (local $t1 v128) (local $t2 v128)
    (local $tl1 i64) (local $th1 i64) (local $tl2 i64) (local $th2 i64)
    (local.set $cL (i32x4.add (i32x4.splat (local.get $c0))
      (v128.const i32x4 0 1 2 3)))
    (local.set $cH (i32x4.add (i32x4.splat (local.get $c0))
      (v128.const i32x4 4 5 6 7)))
    (local.set $p1 (i8x16.shuffle 3 7 11 15 19 23 27 31
                                  2 6 10 14 18 22 26 30
      (local.get $cL) (local.get $cH)))
    (local.set $p2 (i8x16.shuffle 1 5 9 13 17 21 25 29
                                  0 4 8 12 16 20 24 28
      (local.get $cL) (local.get $cH)))
    (local.set $t1 (call $transpose8 (local.get $p1)))
    (local.set $t2 (call $transpose8 (local.get $p2)))
    (local.set $tl1 (i64x2.extract_lane 0 (local.get $t1)))
    (local.set $th1 (i64x2.extract_lane 1 (local.get $t1)))
    (local.set $tl2 (i64x2.extract_lane 0 (local.get $t2)))
    (local.set $th2 (i64x2.extract_lane 1 (local.get $t2)))
    (array.set $v128a (local.get $st) (i32.const 0)
      (v128.or (array.get $v128a (local.get $bases) (i32.const 0))
        (call $mk (i64.const 0)
          (i64.or (i64.or
            (i64.shl (i64.and (i64.shr_u (local.get $tl1) (i64.const 0)) (i64.const 0xFF)) (i64.const 32))
            (i64.shl (i64.and (i64.shr_u (local.get $th1) (i64.const 0)) (i64.const 0xFF)) (i64.const 40)))
          (i64.or
            (i64.shl (i64.and (i64.shr_u (local.get $tl2) (i64.const 0)) (i64.const 0xFF)) (i64.const 48))
            (i64.shl (i64.and (i64.shr_u (local.get $th2) (i64.const 0)) (i64.const 0xFF)) (i64.const 56)))))))
    (array.set $v128a (local.get $st) (i32.const 1)
      (v128.or (array.get $v128a (local.get $bases) (i32.const 1))
        (call $mk (i64.const 0)
          (i64.or (i64.or
            (i64.shl (i64.and (i64.shr_u (local.get $tl1) (i64.const 8)) (i64.const 0xFF)) (i64.const 32))
            (i64.shl (i64.and (i64.shr_u (local.get $th1) (i64.const 8)) (i64.const 0xFF)) (i64.const 40)))
          (i64.or
            (i64.shl (i64.and (i64.shr_u (local.get $tl2) (i64.const 8)) (i64.const 0xFF)) (i64.const 48))
            (i64.shl (i64.and (i64.shr_u (local.get $th2) (i64.const 8)) (i64.const 0xFF)) (i64.const 56)))))))
    (array.set $v128a (local.get $st) (i32.const 2)
      (v128.or (array.get $v128a (local.get $bases) (i32.const 2))
        (call $mk (i64.const 0)
          (i64.or (i64.or
            (i64.shl (i64.and (i64.shr_u (local.get $tl1) (i64.const 16)) (i64.const 0xFF)) (i64.const 32))
            (i64.shl (i64.and (i64.shr_u (local.get $th1) (i64.const 16)) (i64.const 0xFF)) (i64.const 40)))
          (i64.or
            (i64.shl (i64.and (i64.shr_u (local.get $tl2) (i64.const 16)) (i64.const 0xFF)) (i64.const 48))
            (i64.shl (i64.and (i64.shr_u (local.get $th2) (i64.const 16)) (i64.const 0xFF)) (i64.const 56)))))))
    (array.set $v128a (local.get $st) (i32.const 3)
      (v128.or (array.get $v128a (local.get $bases) (i32.const 3))
        (call $mk (i64.const 0)
          (i64.or (i64.or
            (i64.shl (i64.and (i64.shr_u (local.get $tl1) (i64.const 24)) (i64.const 0xFF)) (i64.const 32))
            (i64.shl (i64.and (i64.shr_u (local.get $th1) (i64.const 24)) (i64.const 0xFF)) (i64.const 40)))
          (i64.or
            (i64.shl (i64.and (i64.shr_u (local.get $tl2) (i64.const 24)) (i64.const 0xFF)) (i64.const 48))
            (i64.shl (i64.and (i64.shr_u (local.get $th2) (i64.const 24)) (i64.const 0xFF)) (i64.const 56)))))))
    (array.set $v128a (local.get $st) (i32.const 4)
      (v128.or (array.get $v128a (local.get $bases) (i32.const 4))
        (call $mk (i64.const 0)
          (i64.or (i64.or
            (i64.shl (i64.and (i64.shr_u (local.get $tl1) (i64.const 32)) (i64.const 0xFF)) (i64.const 32))
            (i64.shl (i64.and (i64.shr_u (local.get $th1) (i64.const 32)) (i64.const 0xFF)) (i64.const 40)))
          (i64.or
            (i64.shl (i64.and (i64.shr_u (local.get $tl2) (i64.const 32)) (i64.const 0xFF)) (i64.const 48))
            (i64.shl (i64.and (i64.shr_u (local.get $th2) (i64.const 32)) (i64.const 0xFF)) (i64.const 56)))))))
    (array.set $v128a (local.get $st) (i32.const 5)
      (v128.or (array.get $v128a (local.get $bases) (i32.const 5))
        (call $mk (i64.const 0)
          (i64.or (i64.or
            (i64.shl (i64.and (i64.shr_u (local.get $tl1) (i64.const 40)) (i64.const 0xFF)) (i64.const 32))
            (i64.shl (i64.and (i64.shr_u (local.get $th1) (i64.const 40)) (i64.const 0xFF)) (i64.const 40)))
          (i64.or
            (i64.shl (i64.and (i64.shr_u (local.get $tl2) (i64.const 40)) (i64.const 0xFF)) (i64.const 48))
            (i64.shl (i64.and (i64.shr_u (local.get $th2) (i64.const 40)) (i64.const 0xFF)) (i64.const 56)))))))
    (array.set $v128a (local.get $st) (i32.const 6)
      (v128.or (array.get $v128a (local.get $bases) (i32.const 6))
        (call $mk (i64.const 0)
          (i64.or (i64.or
            (i64.shl (i64.and (i64.shr_u (local.get $tl1) (i64.const 48)) (i64.const 0xFF)) (i64.const 32))
            (i64.shl (i64.and (i64.shr_u (local.get $th1) (i64.const 48)) (i64.const 0xFF)) (i64.const 40)))
          (i64.or
            (i64.shl (i64.and (i64.shr_u (local.get $tl2) (i64.const 48)) (i64.const 0xFF)) (i64.const 48))
            (i64.shl (i64.and (i64.shr_u (local.get $th2) (i64.const 48)) (i64.const 0xFF)) (i64.const 56)))))))
    (array.set $v128a (local.get $st) (i32.const 7)
      (v128.or (array.get $v128a (local.get $bases) (i32.const 7))
        (call $mk (i64.const 0)
          (i64.or (i64.or
            (i64.shl (i64.and (i64.shr_u (local.get $tl1) (i64.const 56)) (i64.const 0xFF)) (i64.const 32))
            (i64.shl (i64.and (i64.shr_u (local.get $th1) (i64.const 56)) (i64.const 0xFF)) (i64.const 40)))
          (i64.or
            (i64.shl (i64.and (i64.shr_u (local.get $tl2) (i64.const 56)) (i64.const 0xFF)) (i64.const 48))
            (i64.shl (i64.and (i64.shr_u (local.get $th2) (i64.const 56)) (i64.const 0xFF)) (i64.const 56))))))))

  ;; ---- bulk AES-256-CTR keystream + XOR ---------------------------------
  ;; caml_nmsimd_ctr_xor round_keys iv src dst first len -> unit
  ;;   round_keys: 1920 bytes, 15 rounds x 8 slices x 16 (see the header);
  ;;   iv: the 16-byte J0 counter block (nonce || 00000001), bytes 12..15 are
  ;;       not read - the counter value comes from [first];
  ;;   src/dst: [len] bytes; they may be the same buffer (every byte is read
  ;;            before it is written);
  ;;   first: the 32-bit GCM counter of the first block of this call.
  ;; One call covers a whole contiguous message: groups of 8 blocks, the last
  ;; group writes only [valid] blocks, so there is no per-batch OCaml round
  ;; trip and no separate tail call.
  (func (export "caml_nmsimd_ctr_xor") (param $rkb (ref eq))
        (param $iv (ref eq)) (param $src (ref eq)) (param $dst (ref eq))
        (param $first (ref eq)) (param $len (ref eq)) (result (ref eq))
    (local $ka (ref $bytes)) (local $ia (ref $bytes))
    (local $sa (ref $bytes)) (local $da (ref $bytes))
    (local $rk (ref $v128a)) (local $st (ref $v128a))
    (local $sout (ref $v128a)) (local $bases (ref $v128a))
    (local $n i32) (local $blocks i32) (local $g i32) (local $valid i32)
    (local $c0 i32)
    (local.set $ka (ref.cast (ref $bytes) (local.get $rkb)))
    (local.set $ia (ref.cast (ref $bytes) (local.get $iv)))
    (local.set $sa (ref.cast (ref $bytes) (local.get $src)))
    (local.set $da (ref.cast (ref $bytes) (local.get $dst)))
    (local.set $n (call $i31 (local.get $len)))
    (local.set $rk (call $load_round_keys (local.get $ka)))
    (local.set $bases (call $nonce_bases (local.get $ia)))
    (local.set $st (array.new_default $v128a (i32.const 8)))
    (local.set $sout (array.new_default $v128a (i32.const 8)))
    (local.set $blocks (i32.shr_u (i32.add (local.get $n) (i32.const 15))
                                  (i32.const 4)))
    (local.set $g (i32.const 0))
    (block $done (loop $groups
      (br_if $done (i32.ge_u (i32.mul (local.get $g) (i32.const 8))
                             (local.get $blocks)))
      (local.set $valid (i32.sub (local.get $blocks)
                                 (i32.mul (local.get $g) (i32.const 8))))
      (if (i32.gt_u (local.get $valid) (i32.const 8))
        (then (local.set $valid (i32.const 8))))
      (local.set $c0 (i32.add (call $Int32_val (local.get $first))
                              (i32.mul (local.get $g) (i32.const 8))))
      (call $counter_group (local.get $bases) (local.get $c0) (local.get $st))
      (call $aes_batch (local.get $rk) (local.get $st) (local.get $sout))
      (call $store_slices (local.get $st) (local.get $sa) (local.get $da)
        (i32.mul (local.get $g) (i32.const 128))
        (i32.sub (local.get $n) (i32.mul (local.get $g) (i32.const 128))))
      (local.set $g (i32.add (local.get $g) (i32.const 1)))
      (br $groups)))
    (call $v31 (i32.const 0)))

  ;; ---- GHASH: one table-free 128-bit multiply ---------------------------
  ;; 128 fixed iterations, mask = i64x2.splat of the sign-extended multiplier
  ;; bit, and mulx as the reflected shift-and-fold (NmSimd.v §5's whole-vector
  ;; shift, done on the two 64-bit lanes with the x^128+x^7+x^2+x+1 fold).
  (func $gmul (param $x v128) (param $y v128) (result v128)
    (local $z v128) (local $v v128) (local $xh i64) (local $m i64)
    (local $mv v128) (local $vl i64) (local $vh i64) (local $nl i64)
    (local $nh i64) (local $lsb i64) (local $i i32)
    (local.set $z (i64x2.splat (i64.const 0)))
    (local.set $v (local.get $y))
    (local.set $xh (i64x2.extract_lane 1 (local.get $x)))
    (local.set $i (i32.const 0))
    (block $d0 (loop $l0
      (br_if $d0 (i32.ge_u (local.get $i) (i32.const 64)))
      (local.set $m (i64.shr_s (local.get $xh) (i64.const 63)))
      (local.set $mv (i64x2.splat (local.get $m)))
      (local.set $z (v128.xor (local.get $z)
                             (v128.and (local.get $v) (local.get $mv))))
      (local.set $xh (i64.shl (local.get $xh) (i64.const 1)))
      (local.set $vl (i64x2.extract_lane 0 (local.get $v)))
      (local.set $vh (i64x2.extract_lane 1 (local.get $v)))
      (local.set $lsb (i64.sub (i64.const 0)
        (i64.and (local.get $vl) (i64.const 1))))
      (local.set $nl (i64.or (i64.shr_u (local.get $vl) (i64.const 1))
                             (i64.shl (local.get $vh) (i64.const 63))))
      (local.set $nh (i64.xor (i64.shr_u (local.get $vh) (i64.const 1))
        (i64.and (i64.const 0xE100000000000000) (local.get $lsb))))
      (local.set $v (i64x2.replace_lane 1 (i64x2.splat (local.get $nl))
                                     (local.get $nh)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $l0)))
    (local.set $xh (i64x2.extract_lane 0 (local.get $x)))
    (local.set $i (i32.const 0))
    (block $d1 (loop $l1
      (br_if $d1 (i32.ge_u (local.get $i) (i32.const 64)))
      (local.set $m (i64.shr_s (local.get $xh) (i64.const 63)))
      (local.set $mv (i64x2.splat (local.get $m)))
      (local.set $z (v128.xor (local.get $z)
                             (v128.and (local.get $v) (local.get $mv))))
      (local.set $xh (i64.shl (local.get $xh) (i64.const 1)))
      (local.set $vl (i64x2.extract_lane 0 (local.get $v)))
      (local.set $vh (i64x2.extract_lane 1 (local.get $v)))
      (local.set $lsb (i64.sub (i64.const 0)
        (i64.and (local.get $vl) (i64.const 1))))
      (local.set $nl (i64.or (i64.shr_u (local.get $vl) (i64.const 1))
                             (i64.shl (local.get $vh) (i64.const 63))))
      (local.set $nh (i64.xor (i64.shr_u (local.get $vh) (i64.const 1))
        (i64.and (i64.const 0xE100000000000000) (local.get $lsb))))
      (local.set $v (i64x2.replace_lane 1 (i64x2.splat (local.get $nl))
                                     (local.get $nh)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $l1)))
    (local.get $z))

  ;; GHASH over the blocks of one byte array, zero-padding the tail block.
  (func $ghash_feed (param $a (ref $bytes)) (param $z v128) (param $h v128)
        (result v128)
    (local $len i32) (local $blocks i32) (local $k i32)
    (local.set $len (array.len (local.get $a)))
    (local.set $blocks (i32.div_u (i32.add (local.get $len) (i32.const 15))
                                  (i32.const 16)))
    (local.set $k (i32.const 0))
    (block $d0 (loop $l0
      (br_if $d0 (i32.ge_u (local.get $k) (local.get $blocks)))
      (local.set $z (call $gmul
        (v128.xor (local.get $z)
                  (call $load16_be (local.get $a)
                    (i32.mul (local.get $k) (i32.const 16))
                    (local.get $len)))
        (local.get $h)))
      (local.set $k (i32.add (local.get $k) (i32.const 1)))
      (br $l0)))
    (local.get $z))

  ;; ---- bulk GHASH ------------------------------------------------------
  ;; caml_nmsimd_ghash h aad ct out -> unit.  Strict (table-free) only: the
  ;; Table path is opt-in and stays on the direct OCaml code (docs/AEAD.md
  ;; §4.3), so this module never indexes an array with a secret-derived value.
  (func (export "caml_nmsimd_ghash") (param $h (ref eq)) (param $aad (ref eq))
        (param $ct (ref eq)) (param $out (ref eq)) (result (ref eq))
    (local $ha (ref $bytes)) (local $aa (ref $bytes)) (local $ca (ref $bytes))
    (local $oa (ref $bytes))
    (local $hv v128) (local $z v128) (local $lblk v128)
    (local $la i64) (local $lc i64)
    (local.set $ha (ref.cast (ref $bytes) (local.get $h)))
    (local.set $aa (ref.cast (ref $bytes) (local.get $aad)))
    (local.set $ca (ref.cast (ref $bytes) (local.get $ct)))
    (local.set $oa (ref.cast (ref $bytes) (local.get $out)))
    (local.set $hv (call $load16_be (local.get $ha) (i32.const 0)
                                    (i32.const 16)))
    (local.set $z (call $ghash_feed (local.get $aa)
                    (i64x2.splat (i64.const 0)) (local.get $hv)))
    (local.set $z (call $ghash_feed (local.get $ca) (local.get $z)
                    (local.get $hv)))
    ;; the length block: len(A)*8 in the high half, len(C)*8 in the low half
    (local.set $la (i64.mul (i64.extend_i32_u (array.len (local.get $aa)))
                            (i64.const 8)))
    (local.set $lc (i64.mul (i64.extend_i32_u (array.len (local.get $ca)))
                            (i64.const 8)))
    (local.set $lblk (call $mk (local.get $lc) (local.get $la)))
    (local.set $z (call $gmul (v128.xor (local.get $z) (local.get $lblk))
                              (local.get $hv)))
    (call $store16_be (local.get $oa) (i32.const 0) (local.get $z))
    (call $v31 (i32.const 0)))

  ;; ======================================================================
  ;; P16 — the nmbuf arena and its kernels
  ;; ======================================================================
  ;; The glue below is deliberately tiny: one loop per function, no
  ;; unrolling, no generator (docs/NMBUF.md).  It moves bytes between an
  ;; OCaml (array i8) and the linear-memory arena the OCaml allocator owns,
  ;; and reports a refusal (-1) instead of trapping when an offset is out of
  ;; range (the OCaml side has already bounds-checked every call).

  ;; current memory size in bytes
  (func $mem_bytes (result i32)
    (i32.mul (memory.size $mem) (i32.const 65536)))

  ;; [off, off+len) lies inside the current memory?
  (func $in_mem (param $off i32) (param $len i32) (result i32)
    (i32.le_u (i32.add (local.get $off) (local.get $len))
              (call $mem_bytes)))

  ;; ---- caml_nmbuf_grow : pages -> new segment base (or -1) --------------
  ;; The returned base is the start of the pages we just obtained.  A second
  ;; grow is not necessarily adjacent (the runtime may have grown memory in
  ;; between), so the OCaml allocator treats every return as a new segment.
  (func (export "caml_nmbuf_grow") (param $pages (ref eq)) (result (ref eq))
    (local $p i32) (local $b i32) (local $r i32)
    (local.set $p (call $i31 (local.get $pages)))
    (if (i32.le_s (local.get $p) (i32.const 0))
      (then (return (call $v31 (i32.const -1)))))
    (local.set $b (call $mem_bytes))
    (local.set $r (memory.grow $mem (local.get $p)))
    (if (i32.eq (local.get $r) (i32.const -1))
      (then (return (call $v31 (i32.const -1)))))
    (if (i32.eq (global.get $arena_base) (i32.const 0))
      (then (global.set $arena_base (local.get $b))))
    (global.set $arena_end
      (i32.add (local.get $b)
               (i32.mul (local.get $p) (i32.const 65536))))
    (call $v31 (local.get $b)))

  ;; the current memory size (diagnostic; the dummy parameter is required)
  (func (export "caml_nmbuf_memory_bytes") (param $dummy (ref eq))
        (result (ref eq))
    (call $v31 (call $mem_bytes)))

  ;; ---- one-byte access -------------------------------------------------
  (func (export "caml_nmbuf_get8") (param $off (ref eq)) (result (ref eq))
    (local $o i32)
    (local.set $o (call $i31 (local.get $off)))
    (if (i32.ge_u (local.get $o) (call $mem_bytes))
      (then (return (call $v31 (i32.const -1)))))
    (call $v31 (i32.load8_u (local.get $o))))

  (func (export "caml_nmbuf_set8") (param $off (ref eq)) (param $v (ref eq))
        (result (ref eq))
    (local $o i32) (local $b i32)
    (local.set $o (call $i31 (local.get $off)))
    (local.set $b (call $i31 (local.get $v)))
    (if (i32.ge_u (local.get $o) (call $mem_bytes))
      (then (return (call $v31 (i32.const -1)))))
    (i32.store8 (local.get $o) (local.get $b))
    (call $v31 (i32.const 0)))

  ;; ---- fill off len byte ----------------------------------------------
  (func (export "caml_nmbuf_fill") (param $off (ref eq)) (param $len (ref eq))
        (param $v (ref eq)) (result (ref eq))
    (local $o i32) (local $n i32) (local $b i32) (local $i i32)
    (local.set $o (call $i31 (local.get $off)))
    (local.set $n (call $i31 (local.get $len)))
    (local.set $b (call $i31 (local.get $v)))
    (if (i32.eqz (call $in_mem (local.get $o) (local.get $n)))
      (then (return (call $v31 (i32.const -1)))))
    (block $d (loop $l
      (br_if $d (i32.ge_u (local.get $i) (local.get $n)))
      (i32.store8 (i32.add (local.get $o) (local.get $i)) (local.get $b))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $l)))
    (call $v31 (i32.const 0)))

  ;; ---- blit_in : bytes src_off dst_off len -----------------------------
  (func (export "caml_nmbuf_blit_in") (param $a (ref eq))
        (param $src_off (ref eq)) (param $dst_off (ref eq))
        (param $len (ref eq)) (result (ref eq))
    (local $arr (ref $bytes)) (local $s i32) (local $d i32) (local $n i32)
    (local $i i32)
    (local.set $arr (ref.cast (ref $bytes) (local.get $a)))
    (local.set $s (call $i31 (local.get $src_off)))
    (local.set $d (call $i31 (local.get $dst_off)))
    (local.set $n (call $i31 (local.get $len)))
    (if (i32.or (i32.gt_u (local.get $n) (array.len (local.get $arr)))
                (i32.or
                  (i32.gt_u (i32.add (local.get $s) (local.get $n))
                            (array.len (local.get $arr)))
                  (i32.eqz (call $in_mem (local.get $d) (local.get $n)))))
      (then (return (call $v31 (i32.const -1)))))
    (block $dd (loop $ll
      (br_if $dd (i32.ge_u (local.get $i) (local.get $n)))
      (i32.store8 (i32.add (local.get $d) (local.get $i))
        (array.get_u $bytes (local.get $arr)
          (i32.add (local.get $s) (local.get $i))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $ll)))
    (call $v31 (i32.const 0)))

  ;; ---- blit_out : src_off bytes dst_off len ----------------------------
  (func (export "caml_nmbuf_blit_out") (param $src_off (ref eq))
        (param $a (ref eq)) (param $dst_off (ref eq)) (param $len (ref eq))
        (result (ref eq))
    (local $arr (ref $bytes)) (local $s i32) (local $d i32) (local $n i32)
    (local $i i32)
    (local.set $arr (ref.cast (ref $bytes) (local.get $a)))
    (local.set $s (call $i31 (local.get $src_off)))
    (local.set $d (call $i31 (local.get $dst_off)))
    (local.set $n (call $i31 (local.get $len)))
    (if (i32.or (i32.gt_u (local.get $n) (array.len (local.get $arr)))
                (i32.or
                  (i32.gt_u (i32.add (local.get $d) (local.get $n))
                            (array.len (local.get $arr)))
                  (i32.eqz (call $in_mem (local.get $s) (local.get $n)))))
      (then (return (call $v31 (i32.const -1)))))
    (block $dd (loop $ll
      (br_if $dd (i32.ge_u (local.get $i) (local.get $n)))
      (array.set $bytes (local.get $arr)
        (i32.add (local.get $d) (local.get $i))
        (i32.load8_u (i32.add (local.get $s) (local.get $i))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $ll)))
    (call $v31 (i32.const 0)))

  ;; ---- 128-bit byte reversal -------------------------------------------
  ;; GHASH's value convention is [load16_be]: lane 1 is bytes 0..7 as a
  ;; big-endian word.  A v128.load gives memory order, so one constant
  ;; shuffle turns it into the accumulator's convention.
  (func $reverse16 (param $v v128) (result v128)
    (i8x16.shuffle 15 14 13 12 11 10 9 8 7 6 5 4 3 2 1 0
      (local.get $v) (local.get $v)))

  ;; 16 bytes at off + 16*block (zero-padded past len) in GHASH byte order.
  ;; A full block is one v128.load + the reverse shuffle; only a partial tail
  ;; block falls back to byte reads, and it never reads past len.
  (func $load16_be_buf (param $off i32) (param $block i32) (param $len i32)
        (result v128)
    (local $a i32) (local $end i32) (local $p i32) (local $j i32)
    (local $c i32) (local $lo i64) (local $hi i64)
    (local.set $a (i32.add (local.get $off)
                           (i32.mul (local.get $block) (i32.const 16))))
    (local.set $end (i32.add (local.get $off) (local.get $len)))
    (if (i32.le_u (i32.add (local.get $a) (i32.const 16)) (local.get $end))
      (then (return (call $reverse16 (v128.load align=1 (local.get $a))))))
    (block $d0 (loop $l0
      (br_if $d0 (i32.ge_u (local.get $j) (i32.const 8)))
      (local.set $p (i32.add (local.get $a) (local.get $j)))
      (local.set $c (if (result i32) (i32.lt_u (local.get $p) (local.get $end))
        (then (i32.load8_u (local.get $p))) (else (i32.const 0))))
      (local.set $hi (i64.or (i64.shl (local.get $hi) (i64.const 8))
                             (i64.extend_i32_u (local.get $c))))
      (local.set $j (i32.add (local.get $j) (i32.const 1)))
      (br $l0)))
    (local.set $j (i32.const 8))
    (block $d1 (loop $l1
      (br_if $d1 (i32.ge_u (local.get $j) (i32.const 16)))
      (local.set $p (i32.add (local.get $a) (local.get $j)))
      (local.set $c (if (result i32) (i32.lt_u (local.get $p) (local.get $end))
        (then (i32.load8_u (local.get $p))) (else (i32.const 0))))
      (local.set $lo (i64.or (i64.shl (local.get $lo) (i64.const 8))
                             (i64.extend_i32_u (local.get $c))))
      (local.set $j (i32.add (local.get $j) (i32.const 1)))
      (br $l1)))
    (call $mk (local.get $lo) (local.get $hi)))

  (func $store16_be_buf (param $off i32) (param $z v128)
    (v128.store align=1 (local.get $off) (call $reverse16 (local.get $z))))

  ;; ---- round keys as 120 v128 slices -----------------------------------
  ;; The blob is 15 rounds x 8 slices x 16 bytes, so each slice is one
  ;; contiguous v128: one load per slice instead of 1920 array.get_u's.
  (func $load_round_keys_buf (param $off i32) (result (ref $v128a))
    (local $rk (ref $v128a)) (local $i i32)
    (local.set $rk (array.new_default $v128a (i32.const 120)))
    (block $d (loop $l
      (br_if $d (i32.ge_u (local.get $i) (i32.const 120)))
      (array.set $v128a (local.get $rk) (local.get $i)
        (v128.load align=1
          (i32.add (local.get $off)
                   (i32.mul (local.get $i) (i32.const 16)))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $l)))
    (local.get $rk))

  ;; ---- nonce bases from the arena --------------------------------------
  ;; Same expansion as $nonce_bases, with the 12 constant bytes read from the
  ;; arena (tiny, done once per call).
  (func $nonce_bases_buf (param $off i32) (result (ref $v128a))
    (local $bases (ref $v128a)) (local $j i32)
    (local $nlo i64) (local $nhi i64)
    (local.set $bases (array.new_default $v128a (i32.const 8)))
    (local.set $nlo (i64.const 0))
    (local.set $nhi (i64.const 0))
    (local.set $j (i32.const 0))
    (block $dn (loop $ln
      (br_if $dn (i32.ge_u (local.get $j) (i32.const 8)))
      (local.set $nlo (i64.or (local.get $nlo)
        (i64.shl
          (i64.extend_i32_u
            (i32.load8_u (i32.add (local.get $off) (local.get $j))))
          (i64.mul (i64.extend_i32_u (local.get $j)) (i64.const 8)))))
      (if (i32.lt_u (local.get $j) (i32.const 4))
        (then (local.set $nhi (i64.or (local.get $nhi)
          (i64.shl
            (i64.extend_i32_u
              (i32.load8_u
                (i32.add (local.get $off) (i32.add (local.get $j) (i32.const 8)))))
            (i64.mul (i64.extend_i32_u (local.get $j)) (i64.const 8)))))))
      (local.set $j (i32.add (local.get $j) (i32.const 1)))
      (br $ln)))
    (array.set $v128a (local.get $bases) (i32.const 0) (call $mk
      (i64.mul (i64.and (i64.shr_u (local.get $nlo) (i64.const 0))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))
      (i64.mul (i64.and (i64.shr_u (local.get $nhi) (i64.const 0))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))))
    (array.set $v128a (local.get $bases) (i32.const 1) (call $mk
      (i64.mul (i64.and (i64.shr_u (local.get $nlo) (i64.const 1))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))
      (i64.mul (i64.and (i64.shr_u (local.get $nhi) (i64.const 1))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))))
    (array.set $v128a (local.get $bases) (i32.const 2) (call $mk
      (i64.mul (i64.and (i64.shr_u (local.get $nlo) (i64.const 2))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))
      (i64.mul (i64.and (i64.shr_u (local.get $nhi) (i64.const 2))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))))
    (array.set $v128a (local.get $bases) (i32.const 3) (call $mk
      (i64.mul (i64.and (i64.shr_u (local.get $nlo) (i64.const 3))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))
      (i64.mul (i64.and (i64.shr_u (local.get $nhi) (i64.const 3))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))))
    (array.set $v128a (local.get $bases) (i32.const 4) (call $mk
      (i64.mul (i64.and (i64.shr_u (local.get $nlo) (i64.const 4))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))
      (i64.mul (i64.and (i64.shr_u (local.get $nhi) (i64.const 4))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))))
    (array.set $v128a (local.get $bases) (i32.const 5) (call $mk
      (i64.mul (i64.and (i64.shr_u (local.get $nlo) (i64.const 5))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))
      (i64.mul (i64.and (i64.shr_u (local.get $nhi) (i64.const 5))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))))
    (array.set $v128a (local.get $bases) (i32.const 6) (call $mk
      (i64.mul (i64.and (i64.shr_u (local.get $nlo) (i64.const 6))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))
      (i64.mul (i64.and (i64.shr_u (local.get $nhi) (i64.const 6))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))))
    (array.set $v128a (local.get $bases) (i32.const 7) (call $mk
      (i64.mul (i64.and (i64.shr_u (local.get $nlo) (i64.const 7))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))
      (i64.mul (i64.and (i64.shr_u (local.get $nhi) (i64.const 7))
        (i64.const 0x0101010101010101)) (i64.const 0xFF))))
    (local.get $bases))

  ;; ---- one 8x8 byte transpose over 8 v128 registers --------------------
  ;; This is the 24-shuffle network of $store_slices, factored out because
  ;; the arena store walks it in both directions: slices -> column words and
  ;; column words -> per-block registers.  o[k] low half = column k,
  ;; o[k] high half = column k+1 of the 8x16 byte matrix a.
  (func $byte_transpose (param $a (ref $v128a)) (param $o (ref $v128a))
    (local $t (ref $v128a))
    (local.set $t (array.new_default $v128a (i32.const 16)))
    (array.set $v128a (local.get $t) (i32.const 0)
      (i8x16.shuffle 0 16 1 17 2 18 3 19 4 20 5 21 6 22 7 23
        (array.get $v128a (local.get $a) (i32.const 0))
        (array.get $v128a (local.get $a) (i32.const 1))))
    (array.set $v128a (local.get $t) (i32.const 1)
      (i8x16.shuffle 0 16 1 17 2 18 3 19 4 20 5 21 6 22 7 23
        (array.get $v128a (local.get $a) (i32.const 2))
        (array.get $v128a (local.get $a) (i32.const 3))))
    (array.set $v128a (local.get $t) (i32.const 2)
      (i8x16.shuffle 0 16 1 17 2 18 3 19 4 20 5 21 6 22 7 23
        (array.get $v128a (local.get $a) (i32.const 4))
        (array.get $v128a (local.get $a) (i32.const 5))))
    (array.set $v128a (local.get $t) (i32.const 3)
      (i8x16.shuffle 0 16 1 17 2 18 3 19 4 20 5 21 6 22 7 23
        (array.get $v128a (local.get $a) (i32.const 6))
        (array.get $v128a (local.get $a) (i32.const 7))))
    (array.set $v128a (local.get $t) (i32.const 4)
      (i8x16.shuffle 8 24 9 25 10 26 11 27 12 28 13 29 14 30 15 31
        (array.get $v128a (local.get $a) (i32.const 0))
        (array.get $v128a (local.get $a) (i32.const 1))))
    (array.set $v128a (local.get $t) (i32.const 5)
      (i8x16.shuffle 8 24 9 25 10 26 11 27 12 28 13 29 14 30 15 31
        (array.get $v128a (local.get $a) (i32.const 2))
        (array.get $v128a (local.get $a) (i32.const 3))))
    (array.set $v128a (local.get $t) (i32.const 6)
      (i8x16.shuffle 8 24 9 25 10 26 11 27 12 28 13 29 14 30 15 31
        (array.get $v128a (local.get $a) (i32.const 4))
        (array.get $v128a (local.get $a) (i32.const 5))))
    (array.set $v128a (local.get $t) (i32.const 7)
      (i8x16.shuffle 8 24 9 25 10 26 11 27 12 28 13 29 14 30 15 31
        (array.get $v128a (local.get $a) (i32.const 6))
        (array.get $v128a (local.get $a) (i32.const 7))))
    (array.set $v128a (local.get $t) (i32.const 8)
      (i8x16.shuffle 0 1 16 17 2 3 18 19 4 5 20 21 6 7 22 23
        (array.get $v128a (local.get $t) (i32.const 0))
        (array.get $v128a (local.get $t) (i32.const 1))))
    (array.set $v128a (local.get $t) (i32.const 9)
      (i8x16.shuffle 8 9 24 25 10 11 26 27 12 13 28 29 14 15 30 31
        (array.get $v128a (local.get $t) (i32.const 0))
        (array.get $v128a (local.get $t) (i32.const 1))))
    (array.set $v128a (local.get $t) (i32.const 10)
      (i8x16.shuffle 0 1 16 17 2 3 18 19 4 5 20 21 6 7 22 23
        (array.get $v128a (local.get $t) (i32.const 2))
        (array.get $v128a (local.get $t) (i32.const 3))))
    (array.set $v128a (local.get $t) (i32.const 11)
      (i8x16.shuffle 8 9 24 25 10 11 26 27 12 13 28 29 14 15 30 31
        (array.get $v128a (local.get $t) (i32.const 2))
        (array.get $v128a (local.get $t) (i32.const 3))))
    (array.set $v128a (local.get $t) (i32.const 12)
      (i8x16.shuffle 0 1 16 17 2 3 18 19 4 5 20 21 6 7 22 23
        (array.get $v128a (local.get $t) (i32.const 4))
        (array.get $v128a (local.get $t) (i32.const 5))))
    (array.set $v128a (local.get $t) (i32.const 13)
      (i8x16.shuffle 8 9 24 25 10 11 26 27 12 13 28 29 14 15 30 31
        (array.get $v128a (local.get $t) (i32.const 4))
        (array.get $v128a (local.get $t) (i32.const 5))))
    (array.set $v128a (local.get $t) (i32.const 14)
      (i8x16.shuffle 0 1 16 17 2 3 18 19 4 5 20 21 6 7 22 23
        (array.get $v128a (local.get $t) (i32.const 6))
        (array.get $v128a (local.get $t) (i32.const 7))))
    (array.set $v128a (local.get $t) (i32.const 15)
      (i8x16.shuffle 8 9 24 25 10 11 26 27 12 13 28 29 14 15 30 31
        (array.get $v128a (local.get $t) (i32.const 6))
        (array.get $v128a (local.get $t) (i32.const 7))))
    (array.set $v128a (local.get $o) (i32.const 0)
      (i8x16.shuffle 0 1 2 3 16 17 18 19 4 5 6 7 20 21 22 23
        (array.get $v128a (local.get $t) (i32.const 8))
        (array.get $v128a (local.get $t) (i32.const 10))))
    (array.set $v128a (local.get $o) (i32.const 1)
      (i8x16.shuffle 8 9 10 11 24 25 26 27 12 13 14 15 28 29 30 31
        (array.get $v128a (local.get $t) (i32.const 8))
        (array.get $v128a (local.get $t) (i32.const 10))))
    (array.set $v128a (local.get $o) (i32.const 2)
      (i8x16.shuffle 0 1 2 3 16 17 18 19 4 5 6 7 20 21 22 23
        (array.get $v128a (local.get $t) (i32.const 9))
        (array.get $v128a (local.get $t) (i32.const 11))))
    (array.set $v128a (local.get $o) (i32.const 3)
      (i8x16.shuffle 8 9 10 11 24 25 26 27 12 13 14 15 28 29 30 31
        (array.get $v128a (local.get $t) (i32.const 9))
        (array.get $v128a (local.get $t) (i32.const 11))))
    (array.set $v128a (local.get $o) (i32.const 4)
      (i8x16.shuffle 0 1 2 3 16 17 18 19 4 5 6 7 20 21 22 23
        (array.get $v128a (local.get $t) (i32.const 12))
        (array.get $v128a (local.get $t) (i32.const 14))))
    (array.set $v128a (local.get $o) (i32.const 5)
      (i8x16.shuffle 8 9 10 11 24 25 26 27 12 13 14 15 28 29 30 31
        (array.get $v128a (local.get $t) (i32.const 12))
        (array.get $v128a (local.get $t) (i32.const 14))))
    (array.set $v128a (local.get $o) (i32.const 6)
      (i8x16.shuffle 0 1 2 3 16 17 18 19 4 5 6 7 20 21 22 23
        (array.get $v128a (local.get $t) (i32.const 13))
        (array.get $v128a (local.get $t) (i32.const 15))))
    (array.set $v128a (local.get $o) (i32.const 7)
      (i8x16.shuffle 8 9 10 11 24 25 26 27 12 13 14 15 28 29 30 31
        (array.get $v128a (local.get $t) (i32.const 13))
        (array.get $v128a (local.get $t) (i32.const 15)))))

  ;; ---- ciphertext slices -> eight 16-byte block registers --------------
  ;; Step 1: byte transpose (columns), step 2: transpose8 per column word
  ;; (the bit transpose), step 3: a four-level 2-source shuffle tree that
  ;; reassembles the per-block bytes.  After step 2 register m holds, in its
  ;; low/high halves, byte 2m / byte 2m+1 of every block; the tree then
  ;; interleaves at 2, 4, 8 and 16 bytes until byte j of register b is byte
  ;; j of block b.
  (func $slices_to_blocks (param $st (ref $v128a)) (param $out (ref $v128a))
    (local $u (ref $v128a)) (local $z (ref $v128a))
    (local $w (ref $v128a)) (local $x (ref $v128a))
    (local $i i32) (local $p i32) (local $q i32)
    (local.set $u (array.new_default $v128a (i32.const 8)))
    (call $byte_transpose (local.get $st) (local.get $u))
    (local.set $i (i32.const 0))
    (block $dt (loop $lt
      (br_if $dt (i32.ge_u (local.get $i) (i32.const 8)))
      (array.set $v128a (local.get $u) (local.get $i)
        (call $transpose8 (array.get $v128a (local.get $u) (local.get $i))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $lt)))
    ;; level 1: interleave the two byte halves of each u register
    (local.set $z (array.new_default $v128a (i32.const 8)))
    (local.set $i (i32.const 0))
    (block $dz (loop $lz
      (br_if $dz (i32.ge_u (local.get $i) (i32.const 8)))
      (array.set $v128a (local.get $z) (local.get $i)
        (i8x16.shuffle 0 8 1 9 2 10 3 11 4 12 5 13 6 14 7 15
          (array.get $v128a (local.get $u) (local.get $i))
          (array.get $v128a (local.get $u) (local.get $i))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $lz)))
    ;; level 2: (z0,z1),(z2,z3),(z4,z5),(z6,z7) at 2-byte granulation
    (local.set $w (array.new_default $v128a (i32.const 8)))
    (local.set $p (i32.const 0))
    (block $dw (loop $lw
      (br_if $dw (i32.ge_u (local.get $p) (i32.const 4)))
      (local.set $q (i32.mul (local.get $p) (i32.const 2)))
      (array.set $v128a (local.get $w) (local.get $q)
        (i8x16.shuffle 0 1 16 17 2 3 18 19 4 5 20 21 6 7 22 23
          (array.get $v128a (local.get $z) (local.get $q))
          (array.get $v128a (local.get $z)
            (i32.add (local.get $q) (i32.const 1)))))
      (array.set $v128a (local.get $w)
        (i32.add (local.get $q) (i32.const 1))
        (i8x16.shuffle 8 9 24 25 10 11 26 27 12 13 28 29 14 15 30 31
          (array.get $v128a (local.get $z) (local.get $q))
          (array.get $v128a (local.get $z)
            (i32.add (local.get $q) (i32.const 1)))))
      (local.set $p (i32.add (local.get $p) (i32.const 1)))
      (br $lw)))
    ;; level 3: (w0,w2)->x0,x1 ; (w1,w3)->x2,x3 ; (w4,w6)->x4,x5 ;
    ;;          (w5,w7)->x6,x7  at 4-byte granulation
    (local.set $x (array.new_default $v128a (i32.const 8)))
    (array.set $v128a (local.get $x) (i32.const 0)
      (i8x16.shuffle 0 1 2 3 16 17 18 19 4 5 6 7 20 21 22 23
        (array.get $v128a (local.get $w) (i32.const 0))
        (array.get $v128a (local.get $w) (i32.const 2))))
    (array.set $v128a (local.get $x) (i32.const 1)
      (i8x16.shuffle 8 9 10 11 24 25 26 27 12 13 14 15 28 29 30 31
        (array.get $v128a (local.get $w) (i32.const 0))
        (array.get $v128a (local.get $w) (i32.const 2))))
    (array.set $v128a (local.get $x) (i32.const 2)
      (i8x16.shuffle 0 1 2 3 16 17 18 19 4 5 6 7 20 21 22 23
        (array.get $v128a (local.get $w) (i32.const 1))
        (array.get $v128a (local.get $w) (i32.const 3))))
    (array.set $v128a (local.get $x) (i32.const 3)
      (i8x16.shuffle 8 9 10 11 24 25 26 27 12 13 14 15 28 29 30 31
        (array.get $v128a (local.get $w) (i32.const 1))
        (array.get $v128a (local.get $w) (i32.const 3))))
    (array.set $v128a (local.get $x) (i32.const 4)
      (i8x16.shuffle 0 1 2 3 16 17 18 19 4 5 6 7 20 21 22 23
        (array.get $v128a (local.get $w) (i32.const 4))
        (array.get $v128a (local.get $w) (i32.const 6))))
    (array.set $v128a (local.get $x) (i32.const 5)
      (i8x16.shuffle 8 9 10 11 24 25 26 27 12 13 14 15 28 29 30 31
        (array.get $v128a (local.get $w) (i32.const 4))
        (array.get $v128a (local.get $w) (i32.const 6))))
    (array.set $v128a (local.get $x) (i32.const 6)
      (i8x16.shuffle 0 1 2 3 16 17 18 19 4 5 6 7 20 21 22 23
        (array.get $v128a (local.get $w) (i32.const 5))
        (array.get $v128a (local.get $w) (i32.const 7))))
    (array.set $v128a (local.get $x) (i32.const 7)
      (i8x16.shuffle 8 9 10 11 24 25 26 27 12 13 14 15 28 29 30 31
        (array.get $v128a (local.get $w) (i32.const 5))
        (array.get $v128a (local.get $w) (i32.const 7))))
    ;; level 4: (x0,x4),(x1,x5),(x2,x6),(x3,x7) at 8-byte granulation
    (local.set $p (i32.const 0))
    (block $do (loop $lo
      (br_if $do (i32.ge_u (local.get $p) (i32.const 4)))
      (local.set $q (i32.mul (local.get $p) (i32.const 2)))
      (array.set $v128a (local.get $out) (local.get $q)
        (i8x16.shuffle 0 1 2 3 4 5 6 7 16 17 18 19 20 21 22 23
          (array.get $v128a (local.get $x) (local.get $p))
          (array.get $v128a (local.get $x)
            (i32.add (local.get $p) (i32.const 4)))))
      (array.set $v128a (local.get $out)
        (i32.add (local.get $q) (i32.const 1))
        (i8x16.shuffle 8 9 10 11 12 13 14 15 24 25 26 27 28 29 30 31
          (array.get $v128a (local.get $x) (local.get $p))
          (array.get $v128a (local.get $x)
            (i32.add (local.get $p) (i32.const 4)))))
      (local.set $p (i32.add (local.get $p) (i32.const 1)))
      (br $lo))))

  ;; ---- store one group of <= 8 blocks, XORing the source in place -------
  ;; Full blocks are one v128.load, one xor and one v128.store; only a
  ;; partial tail block (rem < 16 bytes) goes through the 16-byte scratch.
  (func $xor_tail (param $src i32) (param $dst i32) (param $scratch i32)
        (param $m i32)
    (local $k i32)
    (block $d (loop $l
      (br_if $d (i32.ge_u (local.get $k) (local.get $m)))
      (i32.store8 (i32.add (local.get $dst) (local.get $k))
        (i32.xor
          (i32.load8_u (i32.add (local.get $src) (local.get $k)))
          (i32.load8_u (i32.add (local.get $scratch) (local.get $k)))))
      (local.set $k (i32.add (local.get $k) (i32.const 1)))
      (br $l))))

  (func $store_blocks (param $st (ref $v128a)) (param $src_off i32)
        (param $dst_off i32) (param $n i32) (param $valid i32)
        (param $scratch i32)
    (local $blk (ref $v128a)) (local $j i32) (local $p i32) (local $rem i32)
    (local.set $blk (array.new_default $v128a (i32.const 8)))
    (call $slices_to_blocks (local.get $st) (local.get $blk))
    (block $d (loop $l
      (br_if $d (i32.ge_u (local.get $j) (local.get $valid)))
      (local.set $p (i32.mul (local.get $j) (i32.const 16)))
      (if (i32.le_u (i32.add (local.get $p) (i32.const 16)) (local.get $n))
        (then
          (v128.store align=1
            (i32.add (local.get $dst_off) (local.get $p))
            (v128.xor
              (v128.load align=1 (i32.add (local.get $src_off) (local.get $p)))
              (array.get $v128a (local.get $blk) (local.get $j)))))
        (else
          (local.set $rem (i32.sub (local.get $n) (local.get $p)))
          (v128.store align=1 (local.get $scratch)
            (array.get $v128a (local.get $blk) (local.get $j)))
          (call $xor_tail
            (i32.add (local.get $src_off) (local.get $p))
            (i32.add (local.get $dst_off) (local.get $p))
            (local.get $scratch) (local.get $rem))))
      (local.set $j (i32.add (local.get $j) (i32.const 1)))
      (br $l))))

  ;; ---- caml_nmsimd_ctr_xor_buf -----------------------------------------
  ;; rk_off iv_off src_off dst_off scratch_off first len -> unit.
  ;; Same schedule as caml_nmsimd_ctr_xor (8 blocks per batch, tail truncated
  ;; inside the module) but every byte comes from / goes to the arena.
  (func (export "caml_nmsimd_ctr_xor_buf") (param $rk (ref eq))
        (param $iv (ref eq)) (param $src (ref eq)) (param $dst (ref eq))
        (param $scratch (ref eq)) (param $first (ref eq))
        (param $len (ref eq)) (result (ref eq))
    (local $n i32) (local $blocks i32) (local $g i32) (local $valid i32)
    (local $c0 i32) (local $so i32) (local $do i32) (local $scr i32)
    (local $rkarr (ref $v128a)) (local $st (ref $v128a))
    (local $sout (ref $v128a)) (local $bases (ref $v128a))
    (local.set $rkarr
      (call $load_round_keys_buf (call $i31 (local.get $rk))))
    (local.set $bases
      (call $nonce_bases_buf (call $i31 (local.get $iv))))
    (local.set $so (call $i31 (local.get $src)))
    (local.set $do (call $i31 (local.get $dst)))
    (local.set $scr (call $i31 (local.get $scratch)))
    (local.set $n (call $i31 (local.get $len)))
    (local.set $st (array.new_default $v128a (i32.const 8)))
    (local.set $sout (array.new_default $v128a (i32.const 8)))
    (local.set $blocks
      (i32.shr_u (i32.add (local.get $n) (i32.const 15)) (i32.const 4)))
    (block $done (loop $groups
      (br_if $done
        (i32.ge_u (i32.mul (local.get $g) (i32.const 8)) (local.get $blocks)))
      (local.set $valid
        (i32.sub (local.get $blocks)
                 (i32.mul (local.get $g) (i32.const 8))))
      (if (i32.gt_u (local.get $valid) (i32.const 8))
        (then (local.set $valid (i32.const 8))))
      (local.set $c0
        (i32.add (call $Int32_val (local.get $first))
                 (i32.mul (local.get $g) (i32.const 8))))
      (call $counter_group (local.get $bases) (local.get $c0)
        (local.get $st))
      (call $aes_batch (local.get $rkarr) (local.get $st)
        (local.get $sout))
      (call $store_blocks (local.get $st)
        (i32.add (local.get $so) (i32.mul (local.get $g) (i32.const 128)))
        (i32.add (local.get $do) (i32.mul (local.get $g) (i32.const 128)))
        (i32.sub (local.get $n) (i32.mul (local.get $g) (i32.const 128)))
        (local.get $valid) (local.get $scr))
      (local.set $g (i32.add (local.get $g) (i32.const 1)))
      (br $groups)))
    (call $v31 (i32.const 0)))

  ;; ---- caml_nmsimd_ghash_buf -------------------------------------------
  ;; h_off aad_off aad_len ct_off ct_len out_off -> unit.  The block read is
  ;; one v128.load + the reverse shuffle; only the tail block pads by hand.
  (func $ghash_feed_buf (param $off i32) (param $len i32) (param $z v128)
        (param $h v128) (result v128)
    (local $blocks i32) (local $k i32)
    (local.set $blocks
      (i32.div_u (i32.add (local.get $len) (i32.const 15)) (i32.const 16)))
    (block $d (loop $l
      (br_if $d (i32.ge_u (local.get $k) (local.get $blocks)))
      (local.set $z (call $gmul
        (v128.xor (local.get $z)
          (call $load16_be_buf (local.get $off) (local.get $k)
            (local.get $len)))
        (local.get $h)))
      (local.set $k (i32.add (local.get $k) (i32.const 1)))
      (br $l)))
    (local.get $z))

  (func (export "caml_nmsimd_ghash_buf") (param $h (ref eq))
        (param $aad (ref eq)) (param $aadlen (ref eq))
        (param $ct (ref eq)) (param $ctlen (ref eq)) (param $out (ref eq))
        (result (ref eq))
    (local $ho i32) (local $ao i32) (local $co i32) (local $oo i32)
    (local $la i32) (local $lc i32)
    (local $hv v128) (local $z v128) (local $lblk v128)
    (local.set $ho (call $i31 (local.get $h)))
    (local.set $ao (call $i31 (local.get $aad)))
    (local.set $la (call $i31 (local.get $aadlen)))
    (local.set $co (call $i31 (local.get $ct)))
    (local.set $lc (call $i31 (local.get $ctlen)))
    (local.set $oo (call $i31 (local.get $out)))
    (local.set $hv
      (call $load16_be_buf (local.get $ho) (i32.const 0) (i32.const 16)))
    (local.set $z
      (call $ghash_feed_buf (local.get $ao) (local.get $la)
        (i64x2.splat (i64.const 0)) (local.get $hv)))
    (local.set $z
      (call $ghash_feed_buf (local.get $co) (local.get $lc)
        (local.get $z) (local.get $hv)))
    (local.set $lblk
      (call $mk
        (i64.mul (i64.extend_i32_u (local.get $lc)) (i64.const 8))
        (i64.mul (i64.extend_i32_u (local.get $la)) (i64.const 8))))
    (local.set $z
      (call $gmul (v128.xor (local.get $z) (local.get $lblk))
        (local.get $hv)))
    (call $store16_be_buf (local.get $oo) (local.get $z))
    (call $v31 (i32.const 0))))
