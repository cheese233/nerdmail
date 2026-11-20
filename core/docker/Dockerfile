# NerdMail crypto core — reproducible development image.
#
# Base: the official Tarides OCaml devcontainer
# (https://github.com/tarides/ocaml-devcontainer, image `cuihtlauac/ocaml-devcontainer`).
# We add only what the core monorepo needs:
#
#   * Coq 8.18 (Ubuntu 24.04) for the machine-checked mathematical model.
#   * wabt (wasm-objdump / wasm2wat) for the seal-only export-table audit.
#   * wasmtime, to execute the WASI build produced by wasm_of_ocaml.
#   * wasm_of_ocaml-compiler, to compile the OCaml core to WebAssembly/WASI.
#
# The container is meant to be driven by `scripts/in-container.sh`, which builds
# inside a container-local volume so the Windows bind mount is never used for
# dune's `_build` tree.
FROM cuihtlauac/ocaml-devcontainer:latest

ARG WASMTIME_VERSION=v50.0.1
ARG BINARYEN_VERSION=version_133

USER root

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        cmake \
        coq \
        curl \
        jq \
        ninja-build \
        pkg-config \
        rsync \
        wabt \
        xz-utils \
 && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL \
        "https://github.com/bytecodealliance/wasmtime/releases/download/${WASMTIME_VERSION}/wasmtime-${WASMTIME_VERSION}-x86_64-linux.tar.xz" \
        -o /tmp/wasmtime.tar.xz \
 && tar -xJf /tmp/wasmtime.tar.xz -C /opt \
 && ln -s "/opt/wasmtime-${WASMTIME_VERSION}-x86_64-linux/wasmtime" /usr/local/bin/wasmtime \
 && rm -f /tmp/wasmtime.tar.xz \
 && wasmtime --version

# wasm_of_ocaml needs a recent binaryen (WasmGC support); Ubuntu's 108 is too old.
# The whole toolset must be on PATH: wasm-opt, wasm-merge, wasm-as, wasm-dis, ...
RUN curl -fsSL \
        "https://github.com/WebAssembly/binaryen/releases/download/${BINARYEN_VERSION}/binaryen-${BINARYEN_VERSION}-x86_64-linux.tar.gz" \
        -o /tmp/binaryen.tar.gz \
 && tar -xzf /tmp/binaryen.tar.gz -C /opt \
 && for f in /opt/binaryen-${BINARYEN_VERSION}/bin/*; do ln -sf "$f" /usr/local/bin/"$(basename "$f")"; done \
 && rm -f /tmp/binaryen.tar.gz \
 && wasm-opt --help >/dev/null \
 && wasm-merge --help >/dev/null \
 && echo "binaryen ${BINARYEN_VERSION} on PATH"

USER vscode

ENV OPAMYES=true \
    OPAMCOLOR=never \
    DUNE_CACHE_ROOT=/work/.dune-cache

# Everything below is pure-OCaml (no C stubs, no FFI). `cstruct` is used for
# byte buffers, `alcotest` for the known-answer test suite.
RUN eval "$(opam env)" \
 && opam update -y \
 && opam install -y --no-depexts \
        alcotest \
        cstruct \
        fmt \
        logs \
        wasm_of_ocaml-compiler \
 && opam clean -y -a -c -s

WORKDIR /work

# P18: the SIMD kernel is C, compiled to wasm32 by clang (wasm-ld from lld).
# That is the only C toolchain the project needs.  It is deliberately its own
# layer, after the OCaml toolchain above, so adding or bumping the C compiler
# never invalidates the (slow) opam install.  Ubuntu 24.04 ships clang 18.
USER root
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        clang \
        lld \
 && rm -rf /var/lib/apt/lists/* \
 && clang --version | head -1 \
 && wasm-ld --version

USER vscode