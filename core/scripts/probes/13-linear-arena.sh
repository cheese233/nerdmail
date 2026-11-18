#!/bin/bash
# Probe 13: can a runtime module own a region of the shared linear memory
# (import libc's memory, grow it, keep the delta) and move bytes between an
# OCaml $bytes (GC array) and that region, then read it back with v128.load?
# This is the "custom buffer backed by linear memory" design: kernels would take
# off/len instead of addressing a GC array byte by byte.
set -e
eval "$(opam env)"
W=/tmp/probe-arena; rm -rf $W; mkdir -p $W/bin $W/p; cd $W
for t in wasm-merge wasm-opt wasm-as; do
  R=$(command -v $t)
  printf '#!/bin/bash\nexec %s --enable-simd --enable-gc --enable-multimemory "$@"\n' "$R" > bin/$t
  chmod +x bin/$t
done
cat > p/dune-project <<'D'
(lang dune 3.22)
D
cat > p/dune <<'D'
(executable (name t) (modes byte) (flags (:standard -no-check-prims)))
D

cat > nm.wat <<'WAT'
(module
  (import "env" "memory" (memory $mem 1))
  (type $bytes (array (mut i8)))

  ;; OCaml [int] is an i31 under wasm_of_ocaml, not a boxed int32: the first
  ;; version of this probe used Int32_val on it and trapped with "cast
  ;; failure".  Every int parameter/result below goes through these two.
  (func $i31 (param $x (ref eq)) (result i32)
    (i31.get_s (ref.cast (ref i31) (local.get $x))))
  (func $v31 (param $x i32) (result (ref eq))
    (ref.i31 (local.get $x)))

  (global $base (mut i32) (i32.const 0))

  ;; Grow the shared memory by `pages`; the newly added pages become our arena.
  (func (export "caml_nmprobe_arena_init") (param $pages (ref eq)) (result (ref eq))
    (local $b i32) (local $r i32)
    (local.set $b (i32.mul (memory.size $mem) (i32.const 65536)))
    (local.set $r (memory.grow $mem (call $i31 (local.get $pages))))
    (global.set $base (local.get $b))
    (call $v31 (local.get $b)))

  ;; A second grow, after the OCaml program has run, reports whether the new
  ;; pages still start at base + the first growth (i.e. nobody else grew).
  (func (export "caml_nmprobe_grow_more") (param $pages (ref eq)) (result (ref eq))
    (local $b i32)
    (local.set $b (i32.mul (memory.size $mem) (i32.const 65536)))
    (drop (memory.grow $mem (call $i31 (local.get $pages))))
    (call $v31 (local.get $b)))

  (func (export "caml_nmprobe_fill") (param $off (ref eq)) (result (ref eq))
    (local $a i32)
    (local.set $a (i32.add (global.get $base) (call $i31 (local.get $off))))
    (v128.store (local.get $a) (i64x2.splat (i64.const 0x0102030405060708)))
    (call $v31 (i32.const 0)))

  (func (export "caml_nmprobe_lane") (param $off (ref eq)) (result (ref eq))
    (local $a i32)
    (local.set $a (i32.add (global.get $base) (call $i31 (local.get $off))))
    (call $v31
      (i32.wrap_i64 (i64x2.extract_lane 0 (v128.load (local.get $a))))))

  ;; $bytes -> arena (scalar byte moves: a GC array cannot be read by v128)
  (func (export "caml_nmprobe_copy_in")
        (param $b (ref eq)) (param $off (ref eq)) (param $len (ref eq)) (result (ref eq))
    (local $i i32) (local $dst i32) (local $n i32)
    (local $src (ref $bytes))
    (local.set $src (ref.cast (ref $bytes) (local.get $b)))
    (local.set $n (call $i31 (local.get $len)))
    (local.set $dst (i32.add (global.get $base) (call $i31 (local.get $off))))
    (block $done (loop $l
      (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
      (i32.store8 (i32.add (local.get $dst) (local.get $i))
        (array.get_u $bytes (local.get $src) (local.get $i)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $l)))
    (call $v31 (i32.const 0)))

  ;; arena -> $bytes
  (func (export "caml_nmprobe_copy_out")
        (param $b (ref eq)) (param $off (ref eq)) (param $len (ref eq)) (result (ref eq))
    (local $i i32) (local $src i32) (local $n i32)
    (local $dst (ref $bytes))
    (local.set $dst (ref.cast (ref $bytes) (local.get $b)))
    (local.set $n (call $i31 (local.get $len)))
    (local.set $src (i32.add (global.get $base) (call $i31 (local.get $off))))
    (block $done (loop $l
      (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
      (array.set $bytes (local.get $dst) (local.get $i)
        (i32.load8_u (i32.add (local.get $src) (local.get $i))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $l)))
    (call $v31 (i32.const 0)))

  ;; bulk v128 walk over the arena: proves aligned vector loads work there
  (func (export "caml_nmprobe_v128_sum")
        (param $off (ref eq)) (param $n16 (ref eq)) (result (ref eq))
    (local $i i32) (local $a i32) (local $acc i64) (local $n i32)
    (local.set $a (i32.add (global.get $base) (call $i31 (local.get $off))))
    (local.set $n (call $i31 (local.get $n16)))
    (block $done (loop $l
      (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
      (local.set $acc (i64.add (local.get $acc)
        (i64x2.extract_lane 0
          (v128.load (i32.add (local.get $a) (i32.mul (local.get $i) (i32.const 16)))))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $l)))
    (call $v31 (i32.wrap_i64 (local.get $acc)))))
WAT

cat > p/t.ml <<'ML'
external arena_init : int -> int = "caml_nmprobe_arena_init"
external grow_more : int -> int = "caml_nmprobe_grow_more"
external fill : int -> int = "caml_nmprobe_fill"
external lane : int -> int = "caml_nmprobe_lane"
external copy_in : bytes -> int -> int -> int = "caml_nmprobe_copy_in"
external copy_out : bytes -> int -> int -> int = "caml_nmprobe_copy_out"
external v128_sum : int -> int -> int = "caml_nmprobe_v128_sum"

let () =
  let base = arena_init 16 in
  Printf.printf "arena base = %d (pages*64KiB)\n%!" base;
  (* Does the runtime grow linear memory between our two grows?  If not, a
     single contiguous arena is enough; if it does, the allocator must track
     segments instead of one region. *)
  ignore (Sys.opaque_identity (Bytes.create (1 lsl 20)));
  Gc.full_major ();
  let base2 = grow_more 16 in
  Printf.printf "second grow base = %d (contiguous: %b)\n%!" base2
    (base2 = base + (16 * 65536));
  ignore (fill 0);
  Printf.printf "lane(0) after v128.store = 0x%x (expect 0x5060708)\n%!" (lane 0);
  let n = 1 lsl 20 in
  let src = Bytes.init n (fun i -> Char.chr (i land 0xff)) in
  let dst = Bytes.make n '\000' in
  ignore (copy_in src 0 1024);            (* warm-up *)
  let t0 = Sys.time () in
  ignore (copy_in src 0 n);
  let t1 = Sys.time () in
  ignore (copy_out dst 0 n);
  let t2 = Sys.time () in
  let mib = float_of_int n /. 1048576. in
  Printf.printf "copy_in  %.2f ms (%.1f MiB/s)\n%!" ((t1 -. t0) *. 1000.) (mib /. (t1 -. t0));
  Printf.printf "copy_out %.2f ms (%.1f MiB/s)\n%!" ((t2 -. t1) *. 1000.) (mib /. (t2 -. t1));
  Printf.printf "roundtrip identical: %b\n%!" (src = dst);
  let n16 = 65536 in
  let t3 = Sys.time () in
  let s = v128_sum 0 n16 in
  let t4 = Sys.time () in
  Printf.printf "v128_sum over %d MiB: %.2f ms (%.1f MiB/s), sum=%d\n%!"
    (n16 * 16 / 1048576) ((t4 -. t3) *. 1000.)
    (float_of_int (n16 * 16) /. 1048576. /. (t4 -. t3)) s
ML
( cd p && dune build ./t.bc 2>&1 | tail -3 )

if PATH=$W/bin:$PATH wasm_of_ocaml --enable wasi nm.wat p/_build/default/t.bc -o o.js 2>err.txt; then
  echo "=== LINKED"
  wasmtime -W=all-proposals=y o.assets/code.wasm 2>&1 | head -14
else
  echo "=== MERGE FAILED:"; head -12 err.txt
fi