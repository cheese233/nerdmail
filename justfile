# NerdMail monorepo command runner
# Uses `wslc` on Windows and `docker` on Linux/macOS (override via CONTAINER_CLI).

set shell := ["bash", "-euo", "pipefail", "-c"]
set windows-shell := ["pwsh.exe", "-NoLogo", "-Command"]

container := env("CONTAINER_CLI", if os_family() == "windows" { "wslc" } else { "docker" })
image     := env("NERDMAIL_IMAGE", "nerdmail/core-dev:latest")
volume    := env("NERDMAIL_VOLUME", "nerdmail-work")
core_dir  := justfile_directory() / "core"
vol_rm    := if container == "wslc" { "remove" } else { "rm" }

# List all available recipes
default:
    @just --list

# Internal helper: run a bash command inside the dev container
[private]
_run cmd vol=volume:
    {{container}} run --rm -v "{{core_dir}}:/src" -v "{{vol}}:/work" {{image}} bash -lc '{{cmd}}'

# Build (or rebuild) the core dev container image
image:
    {{container}} build -t {{image}} -f "{{core_dir}}/docker/Dockerfile" "{{core_dir}}/docker"

# Full phase gate: Coq + extraction + build + unit tests + seal-only audit + C kernel + wasmtime smoke
check *args:
    {{container}} run --rm -v "{{core_dir}}:/src" -v "{{volume}}:/work" {{image}} bash /src/scripts/in-container.sh check {{args}}

# Run the full phase gate on a fresh temporary volume and remove it afterward
[windows]
check-pristine vol="nerdmail-work-pristine":
    try { {{container}} run --rm -v "{{core_dir}}:/src" -v "{{vol}}:/work" {{image}} bash /src/scripts/in-container.sh check } finally { {{container}} volume {{vol_rm}} {{vol}} }

[unix]
check-pristine vol="nerdmail-work-pristine":
    trap '{{container}} volume {{vol_rm}} {{vol}} >/dev/null 2>&1 || true' EXIT; {{container}} run --rm -v "{{core_dir}}:/src" -v "{{vol}}:/work" {{image}} bash /src/scripts/in-container.sh check

# Sync core/ into the container work volume
sync:
    {{container}} run --rm -v "{{core_dir}}:/src" -v "{{volume}}:/work" {{image}} bash /src/scripts/in-container.sh sync

# Build all OCaml libraries and executables (dune build @all)
build:
    {{container}} run --rm -v "{{core_dir}}:/src" -v "{{volume}}:/work" {{image}} bash /src/scripts/in-container.sh build

# Run all OCaml unit and integration tests (dune runtest)
test:
    {{container}} run --rm -v "{{core_dir}}:/src" -v "{{volume}}:/work" {{image}} bash /src/scripts/in-container.sh test

# Compile Coq theories and run extraction
coq:
    {{container}} run --rm -v "{{core_dir}}:/src" -v "{{volume}}:/work" {{image}} bash /src/scripts/in-container.sh coq

# Run the full Coq gate (axiom scan, determinism, freshness, stdlib-only compile)
coq-check:
    @just _run 'bash /src/scripts/in-container.sh sync && cd /work && opam exec --switch=ocaml -- bash scripts/check-coq.sh'

# Re-extract Coq OCaml modules and copy them back into core/lib/nmverified_ocaml/
extract:
    @just _run 'bash /src/scripts/in-container.sh sync && opam exec --switch=ocaml -- make -C /work/lib/nmverified extract && cp /work/lib/nmverified_ocaml/*.ml /work/lib/nmverified_ocaml/*.mli /src/lib/nmverified_ocaml/'

# Regenerate core/wasi/nmsimd/kernel_gen.h from Coq and copy it back
gen-kernel:
    @just _run 'bash /src/scripts/in-container.sh sync && cd /work && opam exec --switch=ocaml -- bash scripts/gen-kernel.sh && cp /work/wasi/nmsimd/kernel_gen.h /src/wasi/nmsimd/kernel_gen.h'

# Build and verify the C SIMD kernel + WAT ABI shim (clang, determinism, link+run)
kernel:
    @just _run 'bash /src/scripts/in-container.sh sync && cd /work && opam exec --switch=ocaml -- bash scripts/build-nmsimd-kernel.sh'

# Run the v128 selftest and full vector harness under wasmtime
v128:
    @just _run 'bash /src/scripts/in-container.sh sync && cd /work && opam exec --switch=ocaml -- bash scripts/check-nmsimd-v128.sh'

# Build the WASI artifacts (dist/nmcore.wasm and dist/nmkem.wasm)
wasi:
    {{container}} run --rm -v "{{core_dir}}:/src" -v "{{volume}}:/work" {{image}} bash /src/scripts/in-container.sh wasi

# Run the static seal-only export/import audit on dist/nmcore.wasm
audit:
    @just _run 'bash /src/scripts/in-container.sh sync && cd /work && opam exec --switch=ocaml -- bash scripts/check-seal-only.sh'

# Run the wasmtime smoke tests + cross-process mKEM + Cloudflare Worker shim check
smoke:
    @just _run 'bash /src/scripts/in-container.sh sync && cd /work && opam exec --switch=ocaml -- bash scripts/wasi-smoke.sh'

# Run AEAD throughput benchmarks on dist/nmcore.wasm under wasmtime
bench:
    @just _run 'cd /work && test -f dist/nmcore.wasm || bash /src/scripts/in-container.sh wasi && wasmtime -W=all-proposals=y dist/nmcore.wasm bench'

# Open an interactive shell inside the dev container
shell:
    {{container}} run --rm -it -v "{{core_dir}}:/src" -v "{{volume}}:/work" {{image}} bash /src/scripts/in-container.sh shell

# Remove the container work volume (default: nerdmail-work)
clean-work vol=volume:
    {{container}} volume {{vol_rm}} {{vol}}

# Remove ignored build and scratch leftovers in core/ on the host
clean-host:
    git clean -fdX core/
