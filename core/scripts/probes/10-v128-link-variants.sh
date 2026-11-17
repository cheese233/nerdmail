#!/bin/bash
# Narrow the v128-link failure: does any export from a user runtime module link?
# Variants: (1) no params, (2) explicit type alias, (3) i32 params like the
# shipped runtime modules, (4) same but with a v128 body.
set -e
eval "$(opam env)"
W=/tmp/probe-v128b; rm -rf $W; mkdir -p $W/bin $W/p; cd $W
REAL_MERGE=$(command -v wasm-merge)
printf '#!/bin/bash\nexec %s --enable-simd "$@"\n' "$REAL_MERGE" > bin/wasm-merge
chmod +x bin/wasm-merge

cat > p/dune-project <<'D'
(lang dune 3.22)
D
cat > p/dune <<'D'
(executable (name t) (modes byte) (flags (:standard -no-check-prims)))
D

run_variant () {
  name=$1; wat=$2; ml=$3
  rm -f p/t.ml; printf '%s\n' "$ml" > p/t.ml
  ( cd p && dune build ./t.bc 2>&1 | tail -2 ) || { echo "[$name] OCAML LINK FAILED"; return; }
  if PATH=$W/bin:$PATH wasm_of_ocaml --enable wasi "$wat" p/_build/default/t.bc -o "$name.js" 2>"$name.err"; then
    if wasmtime -W=all-proposals=y "$name.assets/code.wasm" >"$name.out" 2>&1; then
      echo "[$name] LINK+RUN OK: $(cat $name.out | tr '\n' ' ')"
    else
      echo "[$name] links, runtime error: $(head -2 $name.out | tr '\n' ' ')"
    fi
  else
    echo "[$name] MERGE FAILED: $(grep -m1 -E 'Type mismatch|error|Fatal' $name.err | cut -c1-160)"
  fi
}

# 1. constant export, no params
cat > v1.wat <<'WAT'
(module (func (export "caml_v1") (result i32) (i32.const 42)))
WAT
run_variant v1 v1.wat 'external v1 : unit -> int = "caml_v1"
let () = Printf.printf "v1=%d\n" (v1 ())'

# 2. explicit type alias + i32 params
cat > v2.wat <<'WAT'
(module
  (type $t (func (param i32 i32) (result i32)))
  (func (export "caml_v2") (type $t) (i32.add (local.get 0) (local.get 1))))
WAT
run_variant v2 v2.wat 'external v2 : int -> int -> int = "caml_v2"
let () = Printf.printf "v2=%d\n" (v2 20 22)'

# 3. v128 body, i32 params
cat > v3.wat <<'WAT'
(module
  (type $t (func (param i32 i32) (result i32)))
  (func (export "caml_v3") (type $t)
    (i32x4.extract_lane 0
      (i32x4.add (i32x4.splat (local.get 0)) (i32x4.splat (local.get 1))))))
WAT
run_variant v3 v3.wat 'external v3 : int -> int -> int = "caml_v3"
let () = Printf.printf "v3=%d\n" (v3 20 22)'

# 4. v128 working on the shared linear memory (the shape a real kernel needs)
cat > v4.wat <<'WAT'
(module
  (import "libc" "memory" (memory $mem 1))
  (type $t (func (param i32 i32) (result i32)))
  ;; load 16 bytes at addr 0, xor with 16 bytes at addr 16, store at 32, return lane 0
  (func (export "caml_v4") (type $t)
    (v128.store (i32.const 32)
      (v128.xor (v128.load (i32.const 0)) (v128.load (i32.const 16))))
    (i32x4.extract_lane 0 (v128.load (i32.const 32)))))
WAT
run_variant v4 v4.wat 'external v4 : int -> int -> int = "caml_v4"
let () = Printf.printf "v4=%d (expect 0)\n" (v4 1 2)'

echo
echo "=== v128 instruction count in v4 artifact (if it built):"
[ -f v4.assets/code.wasm ] && wasm-objdump -d v4.assets/code.wasm | grep -cE "v128\.|i32x4\.|i64x2\." || echo "(no v4 artifact)"