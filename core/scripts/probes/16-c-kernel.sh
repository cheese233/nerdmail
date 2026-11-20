#!/bin/bash
# Probe 16: inject a C/`-msimd128` kernel as a wasm_of_ocaml runtime module.
#
# Architecture under test (and the one to ship):
#   kernel.wasm (C)  : owns the linear memory (imported from the host, grown by
#                      its own nm_arena_init), exports plain i32 functions,
#                      contains ALL the logic.
#   shim.wat  (ours) : declares NO memory and NO loops; only converts (ref eq)
#                      <-> i32 around the kernel calls.
set -e
eval "$(opam env)"
W=/tmp/probe-c2; rm -rf $W; mkdir -p $W/bin $W/p; cd $W
BO="--enable-gc --enable-multivalue --enable-exception-handling --enable-reference-types --enable-tail-call --enable-bulk-memory --enable-nontrapping-float-to-int --enable-strings --enable-multimemory --enable-simd"
for t in wasm-merge wasm-opt wasm-as; do
  R=$(command -v $t)
  printf '#!/bin/bash\nexec %s %s "$@"\n' "$R" "$BO" > bin/$t
  chmod +x bin/$t
done

if ! command -v clang >/dev/null; then
  sudo apt-get update -qq >/dev/null 2>&1
  sudo apt-get install -y -qq clang lld >/dev/null 2>&1
fi
echo "clang: $(clang --version | head -1)"

cat > kernel.c <<'C'
#include <wasm_simd128.h>

/* The arena lives in this module's (imported) linear memory. */
__attribute__((export_name("nm_arena_init")))
unsigned nm_arena_init(unsigned pages) {
  unsigned base = __builtin_wasm_memory_size(0) * 65536u;
  if (__builtin_wasm_memory_grow(0, pages) == (unsigned)-1) return (unsigned)-1;
  return base;
}

__attribute__((export_name("nm_xor16")))
void nm_xor16(unsigned char* d, const unsigned char* a, const unsigned char* b) {
  wasm_v128_store((void*)d, wasm_v128_xor(wasm_v128_load((const void*)a),
                                          wasm_v128_load((const void*)b)));
}

/* a real loop: exactly the kind of logic that must not be in WAT */
__attribute__((export_name("nm_xor_buf")))
void nm_xor_buf(unsigned char* d, const unsigned char* a, const unsigned char* b, unsigned len) {
  for (unsigned i = 0; i + 16 <= len; i += 16) {
    wasm_v128_store((void*)(d + i),
      wasm_v128_xor(wasm_v128_load((const void*)(a + i)),
                    wasm_v128_load((const void*)(b + i))));
  }
}

/* an 8-block byte transpose: the shape the AES bitslicing step needs */
__attribute__((export_name("nm_transpose8")))
void nm_transpose8(unsigned char* d, const unsigned char* a) {
  v128_t r[8];
  for (int i = 0; i < 8; i++) r[i] = wasm_v128_load((const void*)(a + 16 * i));
  for (int i = 0; i < 8; i++)
    r[i] = wasm_i8x16_shuffle(r[i], r[(i + 1) & 7], 0,16,1,17,2,18,3,19,4,20,5,21,6,22,7,23);
  for (int i = 0; i < 8; i++) wasm_v128_store((void*)(d + 16 * i), r[i]);
}
C

clang --target=wasm32 -O3 -msimd128 -nostdlib -Wl,--no-entry -Wl,--import-memory \
      -Wl,--allow-undefined -o kernel.wasm kernel.c
echo "kernel.wasm: $(stat -c %s kernel.wasm) B; SIMD insns: $(wasm-objdump -d kernel.wasm 2>/dev/null | grep -ci 'v128')"

cat > shim.wat <<'WAT'
(module
  ;; OCaml int <-> i31 (NOT Int32_val: that one wants a boxed int32 and traps on ints)
  (import "kernel" "nm_arena_init" (func $nm_arena_init (param i32) (result i32)))
  (import "kernel" "nm_xor16" (func $nm_xor16 (param i32 i32 i32)))
  (import "kernel" "nm_xor_buf" (func $nm_xor_buf (param i32 i32 i32 i32)))

  (func $i31 (param $v (ref eq)) (result i32)
    (i31.get_s (ref.cast (ref i31) (local.get $v))))

  (func (export "caml_nmprobe_arena") (param $pages (ref eq)) (result (ref eq))
    (ref.i31 (call $nm_arena_init (call $i31 (local.get $pages)))))

  (func (export "caml_nmprobe_xor16") (param $d (ref eq)) (param $a (ref eq))
        (param $b (ref eq)) (result (ref eq))
    (call $nm_xor16 (call $i31 (local.get $d)) (call $i31 (local.get $a))
                    (call $i31 (local.get $b)))
    (ref.i31 (i32.const 0)))

  (func (export "caml_nmprobe_xor_buf") (param $d (ref eq)) (param $a (ref eq))
        (param $b (ref eq)) (param $n (ref eq)) (result (ref eq))
    (call $nm_xor_buf (call $i31 (local.get $d)) (call $i31 (local.get $a))
                      (call $i31 (local.get $b)) (call $i31 (local.get $n)))
    (ref.i31 (i32.const 0))))
WAT

cat > p/dune-project <<'D'
(lang dune 3.22)
D
cat > p/dune <<'D'
(executable (name t) (modes byte) (flags (:standard -no-check-prims)))
D
cat > p/t.ml <<'ML'
external arena : int -> int = "caml_nmprobe_arena"
external xor16 : int -> int -> int -> int = "caml_nmprobe_xor16"
external xor_buf : int -> int -> int -> int -> int = "caml_nmprobe_xor_buf"
external store_pattern : int -> int -> int = "caml_nmprobe_store_pattern" [@@warning "-3"]

let () =
  let base = arena 256 in
  Printf.printf "arena base = %d\n%!" base;
  ignore (xor16 (base + 0) (base + 32) (base + 48));
  let m = 1 lsl 20 in
  ignore (xor_buf base base (base + 16) m);           (* warm *)
  let t0 = Sys.time () in
  ignore (xor_buf base base (base + 16) m);
  let t1 = Sys.time () in
  Printf.printf "1 MiB xor_buf, ONE call, C loop: %.3f ms -> %.1f MiB/s\n%!"
    ((t1 -. t0) *. 1000.) (1.0 /. (t1 -. t0));
  let t2 = Sys.time () in
  for i = 0 to 65535 do ignore (xor16 (base + ((i land 255) lsl 4)) (base + 256) (base + 272)) done;
  let t3 = Sys.time () in
  Printf.printf "65536 single xor16 calls        : %.1f ns/call\n%!"
    ((t3 -. t2) *. 1e9 /. 65536.)
ML
( cd p && dune build ./t.bc 2>&1 | tail -3 )

echo "=== merge: kernel module + gc shim"
PATH=$W/bin:$PATH wasm-merge kernel.wasm kernel shim.wat shim -o nmsimd_probe.wasm
echo "merged: $(stat -c %s nmsimd_probe.wasm) B"
echo "memories in merged module:"
wasm-objdump -x nmsimd_probe.wasm 2>/dev/null | grep -E "^ *- memory|Import\[.*memory" | head -4

if PATH=$W/bin:$PATH wasm_of_ocaml --enable wasi nmsimd_probe.wasm p/_build/default/t.bc -o o.js 2>err.txt; then
  echo "=== INJECTED OK, running:"
  wasmtime -W=all-proposals=y o.assets/code.wasm 2>&1 | head -12
else
  echo "=== INJECT FAILED:"; head -12 err.txt
fi