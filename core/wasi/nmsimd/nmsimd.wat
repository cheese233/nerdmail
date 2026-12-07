;; nmsimd.wat — ABI glue only.  There is NO cryptography in this file.
;;
;; The kernel is wasi/nmsimd/kernel.c: AES-256-CTR (8-block bitsliced batch,
;; canonical Käsper-Schwabe layout, 14 rounds) and GHASH (table-free multiply,
;; strict and four-block aggregated) are compiled to wasm32 with
;;     clang --target=wasm32 -O3 -msimd128 -nostdlib -Wl,--no-entry \
;;           -Wl,--import-memory -Wl,--allow-undefined
;; and merged with this file by scripts/build-nmsimd-kernel.sh:
;;     wasm-merge kernel.wasm kernel nmsimd.wat shim -o nmsimd.wasm
;; The result is an ordinary wasm_of_ocaml runtime module (probes 16 and 17,
;; docs/KERNEL.md).
;;
;; WHAT IS LEFT HERE, AND WHY IT CANNOT MOVE
;;   1. caml_nmbuf_get8/set8/fill/blit_in/blit_out — the only loops, and GC
;;      interop: OCaml bytes/string are `(array (mut i8))` in the WasmGC heap,
;;      not bytes in linear memory, and only this module can read them.  They
;;      stage into the arena; they are plumbing, not a kernel.
;;   2. caml_nmbuf_grow — the arena's page allocator, a call into the kernel's
;;      nm_arena_init.  The C module OWNS the memory: it imports env.memory and
;;      grows it.  This module *imports* the same env.memory and declares NO
;;      memory of its own — a `(memory ...)` here would give the merged module
;;      two memories and break the build (docs/KERNEL.md §4, probe 17).
;;   3. caml_nmsimd_ctr_xor_buf / caml_nmsimd_ghash_buf — thin exports: the
;;      i31/boxed-int32 conversions, then one call into the kernel.  The
;;      `$bytes` bodies P15/P16 carried are deleted: OCaml stages into the
;;      arena for every size now, because C cannot read a GC array (§5).
;;   4. caml_nmsimd_v128_* — one wasm SIMD instruction each (logand, add32,
;;      i8x16.swizzle, ...).  These are lib/nmsimd's fine-grained
;;      Int64x2/Int32x4/Int8x16 primitives, byte-checked against the extracted
;;      model by the selftest; a call into C would be slower than the
;;      instruction they wrap.
;;   5. caml_nmsimd_abi_* — the five ABI-shape selftest exports
;;      (scripts/build-nmsimd-kernel.sh).  abi_subword4 is the S-box oracle and
;;      now calls the kernel's nm_subword4 instead of a second copy of the
;;      circuit.
;;
;; ABI.  Every export takes and returns `(ref eq)` — the documented
;; wasm_of_ocaml runtime-module contract (raw i32 exports are rejected with an
;; exact heap-type mismatch).  Inside, values are converted once:
;;     OCaml int   <-> (ref i31)     i31.get_s / ref.i31
;;     OCaml int32 <-> boxed int32   Int32_val / caml_copy_int32
;;     OCaml int64 <-> boxed int64   Int64_val / caml_copy_int64
;; Int32_val on an OCaml `int` TRAPS: `int` is an i31 here, so every integer
;; parameter goes through $i31 unless it is a real boxed int32 (`first`, and
;; the int32 in/out of the S-box oracle).  That mistake caused every earlier
;; "cast failure" (docs/KERNEL.md §6).
(module
  (type $bytes (array (mut i8)))
  ;; the kernel's memory: imported, not declared (see the header)
  (import "env" "memory" (memory $mem 1))
  (import "env" "Int32_val" (func $Int32_val (param (ref eq)) (result i32)))
  (import "env" "caml_copy_int32"
    (func $caml_copy_int32 (param i32) (result (ref eq))))
  (import "env" "Int64_val" (func $Int64_val (param (ref eq)) (result i64)))
  (import "env" "caml_copy_int64"
    (func $caml_copy_int64 (param i64) (result (ref eq))))
  ;; the C kernel — every algorithm entry point is one of these
  (import "kernel" "nm_arena_init"
    (func $nm_arena_init (param i32) (result i32)))
  (import "kernel" "nm_ctr_xor"
    (func $nm_ctr_xor (param i32 i32 i32 i32 i32 i32 i32)))
  (import "kernel" "nm_ghash"
    (func $nm_ghash (param i32 i32 i32 i32 i32 i32 i32)))
  (import "kernel" "nm_chacha20_xor"
    (func $nm_chacha20_xor (param i32 i32 i32 i32 i32 i32)))
  (import "kernel" "nm_subword4" (func $nm_subword4 (param i32) (result i32)))
  (func $i31 (param $x (ref eq)) (result i32)   ;; an OCaml int, never Int32_val
    (i31.get_s (ref.cast (ref i31) (local.get $x))))
  (func $v31 (param $x i32) (result (ref eq)) (ref.i31 (local.get $x)))
  (func $mk (param $lo i64) (param $hi i64) (result v128)  ;; lanes (lo, hi)
    (i64x2.replace_lane 1 (i64x2.splat (local.get $lo)) (local.get $hi)))
  (func $ld (param $x (ref eq)) (result i64) (call $Int64_val (local.get $x)))
  (func $mem_bytes (result i32) (i32.mul (memory.size $mem) (i32.const 65536)))
  (func $in_mem (param $off i32) (param $len i32) (result i32)
    (i32.le_u (i32.add (local.get $off) (local.get $len)) (call $mem_bytes)))

  ;; ---- the arena: pages -> new segment base (or -1), size, byte access ----
  (func (export "caml_nmbuf_grow") (param $pages (ref eq)) (result (ref eq))
    (local $p i32)
    (local.set $p (call $i31 (local.get $pages)))
    (if (i32.le_s (local.get $p) (i32.const 0))
      (then (return (call $v31 (i32.const -1)))))
    (call $v31 (call $nm_arena_init (local.get $p))))
  (func (export "caml_nmbuf_memory_bytes") (param $dummy (ref eq)) (result (ref eq))
    (call $v31 (call $mem_bytes)))
  (func (export "caml_nmbuf_get8") (param $off (ref eq)) (result (ref eq))
    (local $o i32)
    (local.set $o (call $i31 (local.get $off)))
    (if (i32.ge_u (local.get $o) (call $mem_bytes))
      (then (return (call $v31 (i32.const -1)))))
    (call $v31 (i32.load8_u (local.get $o))))
  (func (export "caml_nmbuf_set8") (param $off (ref eq)) (param $v (ref eq)) (result (ref eq))
    (local $o i32) (local $b i32)
    (local.set $o (call $i31 (local.get $off)))
    (local.set $b (call $i31 (local.get $v)))
    (if (i32.ge_u (local.get $o) (call $mem_bytes))
      (then (return (call $v31 (i32.const -1)))))
    (i32.store8 (local.get $o) (local.get $b))
    (call $v31 (i32.const 0)))
  (func (export "caml_nmbuf_fill") (param $off (ref eq)) (param $len (ref eq)) (param $v (ref eq)) (result (ref eq))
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
  ;; bytes src_off dst_off len : GC array -> arena (the only loop reading GC)
  (func (export "caml_nmbuf_blit_in") (param $a (ref eq)) (param $src_off (ref eq)) (param $dst_off (ref eq)) (param $len (ref eq)) (result (ref eq))
    (local $arr (ref $bytes)) (local $s i32) (local $d i32) (local $n i32)
    (local $i i32)
    (local.set $arr (ref.cast (ref $bytes) (local.get $a)))
    (local.set $s (call $i31 (local.get $src_off)))
    (local.set $d (call $i31 (local.get $dst_off)))
    (local.set $n (call $i31 (local.get $len)))
    (if (i32.or (i32.gt_u (local.get $n) (array.len (local.get $arr)))
                (i32.or (i32.gt_u (i32.add (local.get $s) (local.get $n))
                                  (array.len (local.get $arr)))
                        (i32.eqz (call $in_mem (local.get $d) (local.get $n)))))
      (then (return (call $v31 (i32.const -1)))))
    (block $dd (loop $ll
      (br_if $dd (i32.ge_u (local.get $i) (local.get $n)))
      (i32.store8 (i32.add (local.get $d) (local.get $i))
        (array.get_u $bytes (local.get $arr) (i32.add (local.get $s) (local.get $i))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $ll)))
    (call $v31 (i32.const 0)))
  ;; src_off bytes dst_off len : arena -> GC array
  (func (export "caml_nmbuf_blit_out") (param $src_off (ref eq)) (param $a (ref eq)) (param $dst_off (ref eq)) (param $len (ref eq)) (result (ref eq))
    (local $arr (ref $bytes)) (local $s i32) (local $d i32) (local $n i32)
    (local $i i32)
    (local.set $arr (ref.cast (ref $bytes) (local.get $a)))
    (local.set $s (call $i31 (local.get $src_off)))
    (local.set $d (call $i31 (local.get $dst_off)))
    (local.set $n (call $i31 (local.get $len)))
    (if (i32.or (i32.gt_u (local.get $n) (array.len (local.get $arr)))
                (i32.or (i32.gt_u (i32.add (local.get $d) (local.get $n))
                                  (array.len (local.get $arr)))
                        (i32.eqz (call $in_mem (local.get $s) (local.get $n)))))
      (then (return (call $v31 (i32.const -1)))))
    (block $dd (loop $ll
      (br_if $dd (i32.ge_u (local.get $i) (local.get $n)))
      (array.set $bytes (local.get $arr) (i32.add (local.get $d) (local.get $i))
        (i32.load8_u (i32.add (local.get $s) (local.get $i))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $ll)))
    (call $v31 (i32.const 0)))

  ;; ---- the kernels: conversions, then one call into C --------------------
  ;; rk: 1920-byte bitsliced round keys; iv: 16-byte J0; scratch: 16 arena
  ;; bytes for the partial tail block; first: boxed int32 counter.
  (func (export "caml_nmsimd_ctr_xor_buf") (param $rk (ref eq)) (param $iv (ref eq)) (param $src (ref eq)) (param $dst (ref eq)) (param $scratch (ref eq)) (param $first (ref eq)) (param $len (ref eq)) (result (ref eq))
    (call $nm_ctr_xor (call $i31 (local.get $rk)) (call $i31 (local.get $iv))
      (call $i31 (local.get $src)) (call $i31 (local.get $dst))
      (call $i31 (local.get $scratch)) (call $Int32_val (local.get $first))
      (call $i31 (local.get $len)))
    (call $v31 (i32.const 0)))
  ;; mode 0 = the strict 128-iteration chain (default), 1 = four-block
  ;; aggregated (opt-in, byte-identical, still table-free)
  (func (export "caml_nmsimd_ghash_buf") (param $h (ref eq)) (param $aad (ref eq)) (param $aadlen (ref eq)) (param $ct (ref eq)) (param $ctlen (ref eq)) (param $out (ref eq)) (param $mode (ref eq)) (result (ref eq))
    (call $nm_ghash (call $i31 (local.get $h)) (call $i31 (local.get $aad))
      (call $i31 (local.get $aadlen)) (call $i31 (local.get $ct))
      (call $i31 (local.get $ctlen)) (call $i31 (local.get $out))
      (call $i31 (local.get $mode)))
    (call $v31 (i32.const 0)))
  (func (export "caml_nmsimd_chacha20_xor_buf") (param $key (ref eq)) (param $nonce (ref eq)) (param $c0 (ref eq)) (param $src (ref eq)) (param $dst (ref eq)) (param $len (ref eq)) (result (ref eq))
    (call $nm_chacha20_xor (call $i31 (local.get $key)) (call $i31 (local.get $nonce))
      (call $Int32_val (local.get $c0)) (call $i31 (local.get $src))
      (call $i31 (local.get $dst)) (call $i31 (local.get $len)))
    (call $v31 (i32.const 0)))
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
    (i8x16.swizzle (call $mk (call $ld (local.get $a0)) (call $ld (local.get $a1)))
                   (local.get $idx)))

  ;; ---- fine-grained 128-bit operations: one SIMD instruction each --------
  ;; A v128 cannot be an OCaml value, so every operand half crosses as a boxed
  ;; int64 and every result is one half.  $op_* builds the vector, and each
  ;; export extracts one half of it.
  (func $op_logand (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result v128)
    (v128.and (call $mk (call $ld (local.get $a0)) (call $ld (local.get $a1))) (call $mk (call $ld (local.get $b0)) (call $ld (local.get $b1)))))
  (func $op_logor (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result v128)
    (v128.or (call $mk (call $ld (local.get $a0)) (call $ld (local.get $a1))) (call $mk (call $ld (local.get $b0)) (call $ld (local.get $b1)))))
  (func $op_logxor (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result v128)
    (v128.xor (call $mk (call $ld (local.get $a0)) (call $ld (local.get $a1))) (call $mk (call $ld (local.get $b0)) (call $ld (local.get $b1)))))
  (func $op_logandnot (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result v128)
    (v128.andnot (call $mk (call $ld (local.get $a0)) (call $ld (local.get $a1))) (call $mk (call $ld (local.get $b0)) (call $ld (local.get $b1)))))
  (func $op_lognot (param $a0 (ref eq)) (param $a1 (ref eq)) (result v128)
    (v128.not (call $mk (call $ld (local.get $a0)) (call $ld (local.get $a1)))))
  ;; v128.bitselect v1 v2 v3 = (v1 & v3) | (v2 & ~v3): the mask is the THIRD
  ;; operand, and [Nmsimd.bitselect mask a b] passes (mask, a, b).
  (func $op_bitselect (param $m0 (ref eq)) (param $m1 (ref eq)) (param $x0 (ref eq)) (param $x1 (ref eq)) (param $y0 (ref eq)) (param $y1 (ref eq)) (result v128)
    (v128.bitselect (call $mk (call $ld (local.get $x0)) (call $ld (local.get $x1))) (call $mk (call $ld (local.get $y0)) (call $ld (local.get $y1))) (call $mk (call $ld (local.get $m0)) (call $ld (local.get $m1)))))
  (func $op_add32 (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result v128)
    (i32x4.add (call $mk (call $ld (local.get $a0)) (call $ld (local.get $a1))) (call $mk (call $ld (local.get $b0)) (call $ld (local.get $b1)))))
  (func $op_sub32 (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result v128)
    (i32x4.sub (call $mk (call $ld (local.get $a0)) (call $ld (local.get $a1))) (call $mk (call $ld (local.get $b0)) (call $ld (local.get $b1)))))
  (func $op_cmpeq32 (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result v128)
    (i32x4.eq (call $mk (call $ld (local.get $a0)) (call $ld (local.get $a1))) (call $mk (call $ld (local.get $b0)) (call $ld (local.get $b1)))))
  (func $op_add8 (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result v128)
    (i8x16.add (call $mk (call $ld (local.get $a0)) (call $ld (local.get $a1))) (call $mk (call $ld (local.get $b0)) (call $ld (local.get $b1)))))
  (func $op_shl32 (param $a0 (ref eq)) (param $a1 (ref eq)) (param $k (ref eq)) (result v128)
    (i32x4.shl (call $mk (call $ld (local.get $a0)) (call $ld (local.get $a1))) (call $i31 (local.get $k))))
  (func $op_shr32 (param $a0 (ref eq)) (param $a1 (ref eq)) (param $k (ref eq)) (result v128)
    (i32x4.shr_u (call $mk (call $ld (local.get $a0)) (call $ld (local.get $a1))) (call $i31 (local.get $k))))

  ;; one export per result half; every body is a single instruction
  (func (export "caml_nmsimd_v128_logand_lo") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq)) (call $caml_copy_int64 (i64x2.extract_lane 0 (call $op_logand (local.get $a0) (local.get $a1) (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_logand_hi") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq)) (call $caml_copy_int64 (i64x2.extract_lane 1 (call $op_logand (local.get $a0) (local.get $a1) (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_logor_lo") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq)) (call $caml_copy_int64 (i64x2.extract_lane 0 (call $op_logor (local.get $a0) (local.get $a1) (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_logor_hi") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq)) (call $caml_copy_int64 (i64x2.extract_lane 1 (call $op_logor (local.get $a0) (local.get $a1) (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_logxor_lo") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq)) (call $caml_copy_int64 (i64x2.extract_lane 0 (call $op_logxor (local.get $a0) (local.get $a1) (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_logxor_hi") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq)) (call $caml_copy_int64 (i64x2.extract_lane 1 (call $op_logxor (local.get $a0) (local.get $a1) (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_logandnot_lo") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq)) (call $caml_copy_int64 (i64x2.extract_lane 0 (call $op_logandnot (local.get $a0) (local.get $a1) (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_logandnot_hi") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq)) (call $caml_copy_int64 (i64x2.extract_lane 1 (call $op_logandnot (local.get $a0) (local.get $a1) (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_lognot_lo") (param $a0 (ref eq)) (param $a1 (ref eq)) (result (ref eq)) (call $caml_copy_int64 (i64x2.extract_lane 0 (call $op_lognot (local.get $a0) (local.get $a1)))))
  (func (export "caml_nmsimd_v128_lognot_hi") (param $a0 (ref eq)) (param $a1 (ref eq)) (result (ref eq)) (call $caml_copy_int64 (i64x2.extract_lane 1 (call $op_lognot (local.get $a0) (local.get $a1)))))
  (func (export "caml_nmsimd_v128_bitselect_lo") (param $m0 (ref eq)) (param $m1 (ref eq)) (param $x0 (ref eq)) (param $x1 (ref eq)) (param $y0 (ref eq)) (param $y1 (ref eq)) (result (ref eq)) (call $caml_copy_int64 (i64x2.extract_lane 0 (call $op_bitselect (local.get $m0) (local.get $m1) (local.get $x0) (local.get $x1) (local.get $y0) (local.get $y1)))))
  (func (export "caml_nmsimd_v128_bitselect_hi") (param $m0 (ref eq)) (param $m1 (ref eq)) (param $x0 (ref eq)) (param $x1 (ref eq)) (param $y0 (ref eq)) (param $y1 (ref eq)) (result (ref eq)) (call $caml_copy_int64 (i64x2.extract_lane 1 (call $op_bitselect (local.get $m0) (local.get $m1) (local.get $x0) (local.get $x1) (local.get $y0) (local.get $y1)))))
  (func (export "caml_nmsimd_v128_add32_lo") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq)) (call $caml_copy_int64 (i64x2.extract_lane 0 (call $op_add32 (local.get $a0) (local.get $a1) (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_add32_hi") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq)) (call $caml_copy_int64 (i64x2.extract_lane 1 (call $op_add32 (local.get $a0) (local.get $a1) (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_sub32_lo") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq)) (call $caml_copy_int64 (i64x2.extract_lane 0 (call $op_sub32 (local.get $a0) (local.get $a1) (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_sub32_hi") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq)) (call $caml_copy_int64 (i64x2.extract_lane 1 (call $op_sub32 (local.get $a0) (local.get $a1) (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_cmpeq32_lo") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq)) (call $caml_copy_int64 (i64x2.extract_lane 0 (call $op_cmpeq32 (local.get $a0) (local.get $a1) (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_cmpeq32_hi") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq)) (call $caml_copy_int64 (i64x2.extract_lane 1 (call $op_cmpeq32 (local.get $a0) (local.get $a1) (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_add8_lo") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq)) (call $caml_copy_int64 (i64x2.extract_lane 0 (call $op_add8 (local.get $a0) (local.get $a1) (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_add8_hi") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $b0 (ref eq)) (param $b1 (ref eq)) (result (ref eq)) (call $caml_copy_int64 (i64x2.extract_lane 1 (call $op_add8 (local.get $a0) (local.get $a1) (local.get $b0) (local.get $b1)))))
  (func (export "caml_nmsimd_v128_shl32_lo") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $k (ref eq)) (result (ref eq)) (call $caml_copy_int64 (i64x2.extract_lane 0 (call $op_shl32 (local.get $a0) (local.get $a1) (local.get $k)))))
  (func (export "caml_nmsimd_v128_shl32_hi") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $k (ref eq)) (result (ref eq)) (call $caml_copy_int64 (i64x2.extract_lane 1 (call $op_shl32 (local.get $a0) (local.get $a1) (local.get $k)))))
  (func (export "caml_nmsimd_v128_shr32_lo") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $k (ref eq)) (result (ref eq)) (call $caml_copy_int64 (i64x2.extract_lane 0 (call $op_shr32 (local.get $a0) (local.get $a1) (local.get $k)))))
  (func (export "caml_nmsimd_v128_shr32_hi") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $k (ref eq)) (result (ref eq)) (call $caml_copy_int64 (i64x2.extract_lane 1 (call $op_shr32 (local.get $a0) (local.get $a1) (local.get $k)))))
  (func (export "caml_nmsimd_v128_extract32_i32") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $i (ref eq)) (result (ref eq))
    (local $v v128) (local $k i32)
    (local.set $v (call $mk (call $ld (local.get $a0)) (call $ld (local.get $a1))))
    (local.set $k (call $i31 (local.get $i)))
    (call $caml_copy_int32
      (if (result i32) (i32.eqz (local.get $k))
        (then (i32x4.extract_lane 0 (local.get $v)))
        (else (if (result i32) (i32.eq (local.get $k) (i32.const 1))
          (then (i32x4.extract_lane 1 (local.get $v)))
          (else (if (result i32) (i32.eq (local.get $k) (i32.const 2))
            (then (i32x4.extract_lane 2 (local.get $v)))
            (else (i32x4.extract_lane 3 (local.get $v))))))))))
  (func (export "caml_nmsimd_v128_shuffle8_lo") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $i0 (ref eq)) (param $i1 (ref eq)) (param $i2 (ref eq)) (param $i3 (ref eq)) (param $i4 (ref eq)) (param $i5 (ref eq)) (param $i6 (ref eq)) (param $i7 (ref eq)) (param $i8 (ref eq)) (param $i9 (ref eq)) (param $i10 (ref eq)) (param $i11 (ref eq)) (param $i12 (ref eq)) (param $i13 (ref eq)) (param $i14 (ref eq)) (param $i15 (ref eq)) (result (ref eq)) (call $caml_copy_int64 (i64x2.extract_lane 0 (call $shuf8 (local.get $a0) (local.get $a1) (call $i31 (local.get $i0)) (call $i31 (local.get $i1)) (call $i31 (local.get $i2)) (call $i31 (local.get $i3)) (call $i31 (local.get $i4)) (call $i31 (local.get $i5)) (call $i31 (local.get $i6)) (call $i31 (local.get $i7)) (call $i31 (local.get $i8)) (call $i31 (local.get $i9)) (call $i31 (local.get $i10)) (call $i31 (local.get $i11)) (call $i31 (local.get $i12)) (call $i31 (local.get $i13)) (call $i31 (local.get $i14)) (call $i31 (local.get $i15))))))
  (func (export "caml_nmsimd_v128_shuffle8_hi") (param $a0 (ref eq)) (param $a1 (ref eq)) (param $i0 (ref eq)) (param $i1 (ref eq)) (param $i2 (ref eq)) (param $i3 (ref eq)) (param $i4 (ref eq)) (param $i5 (ref eq)) (param $i6 (ref eq)) (param $i7 (ref eq)) (param $i8 (ref eq)) (param $i9 (ref eq)) (param $i10 (ref eq)) (param $i11 (ref eq)) (param $i12 (ref eq)) (param $i13 (ref eq)) (param $i14 (ref eq)) (param $i15 (ref eq)) (result (ref eq)) (call $caml_copy_int64 (i64x2.extract_lane 1 (call $shuf8 (local.get $a0) (local.get $a1) (call $i31 (local.get $i0)) (call $i31 (local.get $i1)) (call $i31 (local.get $i2)) (call $i31 (local.get $i3)) (call $i31 (local.get $i4)) (call $i31 (local.get $i5)) (call $i31 (local.get $i6)) (call $i31 (local.get $i7)) (call $i31 (local.get $i8)) (call $i31 (local.get $i9)) (call $i31 (local.get $i10)) (call $i31 (local.get $i11)) (call $i31 (local.get $i12)) (call $i31 (local.get $i13)) (call $i31 (local.get $i14)) (call $i31 (local.get $i15))))))

  ;; ---- ABI-shape selftest exports (scripts/build-nmsimd-kernel.sh) ------
  ;; One export per shape the runtime-module ABI must support, so the link+run
  ;; smoke test proves that (ref eq) parameters link, that OCaml ints arrive as
  ;; i31 and go back as i31, that a $bytes array is read in place, and that a
  ;; 128-bit value round trips through Int64_val -> caml_copy_int64.
  (func (export "caml_nmsimd_abi_ident") (param $x (ref eq)) (result (ref eq))
    (local.get $x))
  (func (export "caml_nmsimd_abi_add") (param $a (ref eq)) (param $b (ref eq)) (result (ref eq))
    (call $v31 (i32.add (call $i31 (local.get $a)) (call $i31 (local.get $b)))))
  (func (export "caml_nmsimd_abi_blen") (param $b (ref eq)) (result (ref eq))
    (call $v31 (array.len (ref.cast (ref $bytes) (local.get $b)))))
  (func (export "caml_nmsimd_abi_bget") (param $b (ref eq)) (param $i (ref eq)) (result (ref eq))
    (call $v31 (array.get_u $bytes (ref.cast (ref $bytes) (local.get $b))
                                (call $i31 (local.get $i)))))
  (func (export "caml_nmsimd_abi_i64x2") (param $x (ref eq)) (result (ref eq))
    (local $v v128)
    (local.set $v (i64x2.splat (call $ld (local.get $x))))
    (call $caml_copy_int64
      (i64.or (i64x2.extract_lane 0 (local.get $v))
              (i64.sub (i64x2.extract_lane 1 (local.get $v))
                       (i64x2.extract_lane 1 (local.get $v))))))
  ;; the S-box oracle: a boxed int32 through the C kernel's nm_subword4
  (func (export "caml_nmsimd_abi_subword4") (param $x (ref eq)) (result (ref eq))
    (call $caml_copy_int32 (call $nm_subword4 (call $Int32_val (local.get $x))))))