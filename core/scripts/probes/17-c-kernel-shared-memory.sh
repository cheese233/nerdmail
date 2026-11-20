#!/bin/bash
# Probe 17: can the WAT glue and the C kernel share ONE memory?
#
# Probe 16 established that a C `-msimd128` module becomes an ordinary
# wasm_of_ocaml runtime module and that `wasm-merge` maps its
# `(import "env" "memory")` onto the artifact's memory.  Its shim declared no
# memory at all, because a shim that DECLARES a memory gives the merged module
# two of them.
#
# P18's shim still has to touch the arena: `caml_nmbuf_blit_in` /
# `caml_nmbuf_blit_out` copy between a GC `(array i8)` and linear memory, and
# only the WAT can read a `(array i8)`.  So the question this probe answers is:
# does a shim that IMPORTS the very same `(import "env" "memory")` as the C
# module end up in the same memory, with still exactly one memory in the
# merged module and in the final artifact?
#
# The test writes through each side and reads back through the other:
#   1. C `nm_arena_init` grows the memory and returns the new base;
#   2. C stores a v128 pattern there;
#   3. WAT reads byte 0 of that address with i32.load8_u   (C -> WAT);
#   4. WAT blits a GC `bytes` into the arena               (GC -> memory);
#   5. C reads the byte the WAT just wrote                 (WAT -> C);
#   6. WAT blits the arena back out into a GC `bytes`.
set -e
eval "$(opam env --switch=ocaml --set-switch 2>/dev/null)" || true
W=/tmp/probe-c3; rm -rf $W; mkdir -p $W/bin $W/p; cd $W
BO="--enable-gc --enable-multivalue --enable-exception-handling --enable-reference-types --enable-tail-call --enable-bulk-memory --enable-nontrapping-float-to-int --enable-strings --enable-multimemory --enable-simd"
for t in wasm-merge wasm-opt wasm-as; do
  R=$(command -v $t)
  printf '#!/bin/bash\nexec %s %s "$@"\n' "$R" "$BO" > bin/$t
  chmod +x bin/$t
done

command -v clang >/dev/null || { echo "probe 17: clang missing"; exit 1; }
echo "clang: $(clang --version | head -1)"

cat > kernel.c <<'C'
#include <wasm_simd128.h>

/* the arena lives in this module's (imported) linear memory; the base of the
   memory is address 0, so an "offset" is a plain pointer. */
__attribute__((export_name("nm_arena_init")))
unsigned nm_arena_init(unsigned pages) {
  unsigned base = __builtin_wasm_memory_size(0) * 65536u;
  if (__builtin_wasm_memory_grow(0, pages) == (unsigned)-1) return (unsigned)-1;
  return base;
}

__attribute__((export_name("nm_put16")))
void nm_put16(unsigned off) {
  wasm_v128_store((void *)(unsigned long)off,
                  wasm_i8x16_splat(0x5A));
}

/* the low byte at off, as the C side sees it */
__attribute__((export_name("nm_get8")))
unsigned nm_get8(unsigned off) {
  return (unsigned)(*(volatile unsigned char *)(unsigned long)off);
}
C

clang --target=wasm32 -O3 -msimd128 -nostdlib -Wl,--no-entry -Wl,--import-memory \
      -Wl,--allow-undefined -o kernel.wasm kernel.c
echo "kernel.wasm: $(stat -c %s kernel.wasm) B, $(wasm-objdump -d kernel.wasm | grep -ci v128) v128 insns"
echo "kernel memory declaration:"
wasm-objdump -x kernel.wasm | grep -E 'Import\[|memory' | head -4

cat > shim.wat <<'WAT'
(module
  (type $bytes (array (mut i8)))
  ;; the SAME import the C module makes: one memory, owned by whoever created
  ;; the instance (the wasm_of_ocaml runtime), addressed by absolute offsets
  (import "env" "memory" (memory $mem 1))
  (import "kernel" "nm_arena_init" (func $nm_arena_init (param i32) (result i32)))
  (import "kernel" "nm_put16" (func $nm_put16 (param i32)))
  (import "kernel" "nm_get8" (func $nm_get8 (param i32) (result i32)))

  (func $i31 (param $v (ref eq)) (result i32)
    (i31.get_s (ref.cast (ref i31) (local.get $v))))

  (func (export "caml_nmprobe_grow") (param $pages (ref eq)) (result (ref eq))
    (ref.i31 (call $nm_arena_init (call $i31 (local.get $pages)))))
  (func (export "caml_nmprobe_put") (param $off (ref eq)) (result (ref eq))
    (call $nm_put16 (call $i31 (local.get $off)))
    (ref.i31 (i32.const 0)))
  ;; WAT reading memory the C side wrote
  (func (export "caml_nmprobe_wat_get8") (param $off (ref eq)) (result (ref eq))
    (ref.i31 (i32.load8_u (call $i31 (local.get $off)))))
  ;; WAT writing memory the C side will read
  (func (export "caml_nmprobe_wat_set8") (param $off (ref eq)) (param $v (ref eq))
        (result (ref eq))
    (i32.store8 (call $i31 (local.get $off)) (call $i31 (local.get $v)))
    (ref.i31 (i32.const 0)))
  ;; C reading memory, from OCaml's point of view
  (func (export "caml_nmprobe_c_get8") (param $off (ref eq)) (result (ref eq))
    (ref.i31 (call $nm_get8 (call $i31 (local.get $off)))))
  ;; GC bytes -> arena  (the shape of caml_nmbuf_blit_in)
  (func (export "caml_nmprobe_blit_in") (param $a (ref eq)) (param $so (ref eq))
        (param $d (ref eq)) (param $n (ref eq)) (result (ref eq))
    (local $arr (ref $bytes)) (local $i i32)
    (local.set $arr (ref.cast (ref $bytes) (local.get $a)))
    (block $d (loop $l
      (br_if $d (i32.ge_u (local.get $i) (call $i31 (local.get $n))))
      (i32.store8 (i32.add (call $i31 (local.get $d)) (local.get $i))
        (array.get_u $bytes (local.get $arr)
          (i32.add (call $i31 (local.get $so)) (local.get $i))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $l)))
    (ref.i31 (i32.const 0)))
  ;; arena -> GC bytes  (the shape of caml_nmbuf_blit_out)
  (func (export "caml_nmprobe_blit_out") (param $s (ref eq)) (param $a (ref eq))
        (param $d (ref eq)) (param $n (ref eq)) (result (ref eq))
    (local $arr (ref $bytes)) (local $i i32)
    (local.set $arr (ref.cast (ref $bytes) (local.get $a)))
    (block $d (loop $l
      (br_if $d (i32.ge_u (local.get $i) (call $i31 (local.get $n))))
      (array.set $bytes (local.get $arr)
        (i32.add (call $i31 (local.get $d)) (local.get $i))
        (i32.load8_u (i32.add (call $i31 (local.get $s)) (local.get $i))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $l)))
    (ref.i31 (i32.const 0)))
  (func (export "caml_nmprobe_mem_bytes") (param $dummy (ref eq)) (result (ref eq))
    (ref.i31 (i32.mul (memory.size $mem) (i32.const 65536)))))
WAT

cat > p/dune-project <<'D'
(lang dune 3.22)
D
cat > p/dune <<'D'
(executable (name t) (modes byte) (flags (:standard -no-check-prims)))
D
cat > p/t.ml <<'ML'
external grow : int -> int = "caml_nmprobe_grow"
external put : int -> int = "caml_nmprobe_put"
external wat_get8 : int -> int = "caml_nmprobe_wat_get8"
external wat_set8 : int -> int -> int = "caml_nmprobe_wat_set8"
external c_get8 : int -> int = "caml_nmprobe_c_get8"
external blit_in : bytes -> int -> int -> int -> int = "caml_nmprobe_blit_in"
external blit_out : int -> bytes -> int -> int -> int = "caml_nmprobe_blit_out"
external mem_bytes : int -> int = "caml_nmprobe_mem_bytes"

let () =
  let before = mem_bytes 0 in
  let base = grow 4 in
  Printf.printf "memory before %d, arena base %d, after %d\n%!"
    before base (mem_bytes 0);
  ignore (put (base + 32));
  Printf.printf "C wrote 0x5A at base+32; WAT reads %02x\n%!" (wat_get8 (base + 32));
  ignore (wat_set8 (base + 48) 0xC3);
  Printf.printf "WAT wrote 0xC3 at base+48; C reads %02x\n%!" (c_get8 (base + 48));
  let msg = Bytes.of_string "P18: one memory, two modules." in
  ignore (blit_in msg 0 (base + 64) (Bytes.length msg));
  let out = Bytes.make (Bytes.length msg) '\000' in
  ignore (blit_out (base + 64) out 0 (Bytes.length msg));
  Printf.printf "GC -> arena -> GC: %s\n%!" (Bytes.to_string out)
ML
( cd p && dune build ./t.bc 2>&1 | tail -3 )

echo "=== merge: C kernel + WAT shim that imports the same env.memory"
PATH=$W/bin:$PATH wasm-merge kernel.wasm kernel shim.wat shim -o merged.wasm
echo "merged: $(stat -c %s merged.wasm) B"
echo "memories in the merged module (imports + declarations + exports):"
wasm-objdump -x merged.wasm | grep -E 'Import\[.*memory|^ *- memory|Memory\[' | head -6

if PATH=$W/bin:$PATH wasm_of_ocaml --enable wasi merged.wasm p/_build/default/t.bc -o o.js 2>err.txt; then
  echo "=== INJECTED OK, running:"
  wasmtime -W=all-proposals=y o.assets/code.wasm 2>&1 | head -12
  echo "=== final artifact memories:"
  wasm-objdump -x o.assets/code.wasm | grep -cE '^ *- memory|Import\[.*memory'
else
  echo "=== INJECT FAILED:"; head -12 err.txt
fi