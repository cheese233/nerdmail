#!/bin/bash
# Probe: (a) does a v128 runtime module link into a wasm_of_ocaml artifact and
# run, when wasm-merge/wasm-opt are wrapped to enable simd?  (b) is Bigarray
# backed by linear memory (zero-copy for a v128 kernel) or by WasmGC arrays?
set -e
eval "$(opam env)"
W=/tmp/probe-v128; rm -rf $W; mkdir -p $W/bin $W/extp $W/ba; cd $W

# ---- wrappers that add --enable-simd to the binaryen tools ----
REAL_MERGE=$(command -v wasm-merge); REAL_OPT=$(command -v wasm-opt); REAL_AS=$(command -v wasm-as)
cat > bin/wasm-merge <<EOF
#!/bin/bash
exec $REAL_MERGE --enable-simd "\$@"
EOF
cat > bin/wasm-opt <<EOF
#!/bin/bash
exec $REAL_OPT --enable-simd "\$@"
EOF
cat > bin/wasm-as <<EOF
#!/bin/bash
exec $REAL_AS --enable-simd "\$@"
EOF
chmod +x bin/wasm-merge bin/wasm-opt bin/wasm-as

cat > nmprobe.wat <<'WAT'
(module
  ;; XOR a 16-byte buffer at ptr with a v128 constant, 16 bytes at a time is
  ;; not reachable from OCaml strings, so this probe just proves the call path:
  ;; a v128 value crosses the boundary as two i64 halves.
  (func (export "caml_nmprobe_lanes") (param i64 i64) (result i64)
    (local $v v128)
    (local.set $v (i64x2.replace_lane 0 (i64x2.splat (local.get 0)) (local.get 1)))
    (i64x2.extract_lane 1 (local.get $v)))
  (func (export "caml_nmprobe_xor") (param i64 i64) (result i64)
    (i64x2.extract_lane 0
      (v128.xor (i64x2.splat (local.get 0)) (i64x2.splat (local.get 1))))))
WAT

cat > extp/dune-project <<'D'
(lang dune 3.22)
D
cat > extp/dune <<'D'
(executable (name ext) (modes byte)
 (flags (:standard -no-check-prims)))
D
cat > extp/ext.ml <<'ML'
external nmprobe_lanes : int64 -> int64 -> int64 = "caml_nmprobe_lanes"
external nmprobe_xor : int64 -> int64 -> int64 = "caml_nmprobe_xor"

let () =
  Printf.printf "probe_lanes 7 9 = %Ld (expect 9)\n%!" (nmprobe_lanes 7L 9L);
  Printf.printf "probe_xor 0x0f 0x33 = %Ld (expect 60)\n%!"
    (nmprobe_xor 0x0fL 0x33L)
ML
( cd extp && dune build ./ext.bc 2>&1 | tail -3 )

echo "=== (a) link a v128 runtime module with the wrappers on PATH ==="
PATH=$W/bin:$PATH wasm_of_ocaml --enable wasi nmprobe.wat extp/_build/default/ext.bc -o ext.js 2>&1 | tail -4 || {
  echo "LINK FAILED"; }
if [ -f ext.assets/code.wasm ]; then
  wasm-objdump -x ext.assets/code.wasm | grep -i nmprobe | head -3
  echo "--- run under wasmtime:"
  wasmtime -W=all-proposals=y ext.assets/code.wasm 2>&1 | tail -4
  echo "--- v128 instruction count in the artifact:"
  wasm-objdump -d ext.assets/code.wasm | grep -cE "i64x2|i32x4|i8x16|v128" || true
else
  echo "no artifact"
fi

echo
echo "=== (b) Bigarray: linear memory or WasmGC array? ==="
cat > ba/dune-project <<'D'
(lang dune 3.22)
D
cat > ba/dune <<'D'
(executable (name baz) (modes byte,wasm))
D
cat > ba/baz.ml <<'ML'
let () =
  let a = Bigarray.(Array1.create int8_unsigned c_layout 64) in
  for i = 0 to 63 do a.{i} <- Char.chr (i * 3) done;
  let s = ref 0 in
  for i = 0 to 63 do s := !s + Bigarray.Array1.get a i done;
  Printf.printf "bigarray sum = %d\n%!" !s
ML
( cd ba && dune build ./baz.bc.wasm.js 2>&1 | tail -3 )
echo "--- wasm_of_ocaml runtime module list mentions bigarray; inspect the artifact:"
if [ -f ba/_build/default/baz.bc.wasm.js ]; then
  ls ba/_build/default/*.assets/ 2>/dev/null | head -3
  for f in ba/_build/default/*.assets/code.wasm; do
    echo "artifact: $f"
    echo "linear-memory byte ops (i32.load/store):"; wasm-objdump -d "$f" | grep -cE "i32\.load|i32\.store" || true
    echo "(if the bigarray lives in linear memory, the runtime's bigarray module shows up"
    echo " with i32.load8_u / i32.store8 patterns; GC arrays use array.get/set instead)"
  done
fi