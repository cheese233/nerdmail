# NerdMail monorepo command runner
# Subrepos are mounted as `just` modules (e.g. `just core check`, `just core audit`).
# Uses `wslc` on Windows and `docker` on Linux/macOS (override via CONTAINER_CLI).

set shell := ["bash", "-euo", "pipefail", "-c"]
set windows-shell := ["pwsh.exe", "-NoLogo", "-Command"]

# Crypto core (OCaml + Coq + C SIMD + WASI)
mod core

# List all available recipes (including subrepos)
default:
    @just --list --list-submodules
