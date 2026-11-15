#!/bin/bash
set -e
export OPAMYES=true
eval "$(opam env)"
mkdir -p /tmp/wt && cd /tmp/wt
cat > foo.ml <<'ML'
let () =
  print_endline "hello from wasi";
  Printf.printf "sha-free arithmetic: %d\n" (6 * 7)
ML
ocamlc -o foo.byte foo.ml
echo "=== wasm_of_ocaml version"
wasm_of_ocaml --version 2>&1 | head -3 || true
echo "=== compile with --enable wasi"
wasm_of_ocaml --enable wasi foo.byte -o foo.js
echo "=== artifacts"
find . -maxdepth 2 -type f | sort | head -30
echo "=== import list"
wasm-objdump -x foo.assets/code.wasm 2>/dev/null | sed -n '/Import\[/,/Function\[/p' | head -40
echo "=== run under wasmtime"
wasmtime -W=all-proposals=y foo.assets/code.wasm; echo "exit=$?"