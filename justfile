# NerdMail polyglot monorepo command runner (zero root package.json / node_modules).
# Subsystems are mounted as `just` modules (e.g. `just core check`, `just backend check`, `just client web dev`, `just infra preview`).
# Uses `wslc` on Windows and `docker` on Linux/macOS (override via CONTAINER_CLI).

set shell := ["bash", "-euo", "pipefail", "-c"]
set windows-shell := ["pwsh.exe", "-NoLogo", "-Command"]

# Crypto core (OCaml + Coq + C SIMD + WASI)
mod core
# TypeScript backend + Cloudflare Worker (isolated pnpm workspace in backend/)
mod backend 'backend'
# Client workspace (MDUI v2 + htmx 4 + SW + Tauri v2, isolated in apps/client/)
mod client 'apps/client'
# Pulumi TypeScript IaC (Cloudflare + AWS SES)
mod infra

# List all available recipes (including subrepos)
default:
    @just --list --list-submodules

# Install dependencies for both backend and client workspaces
install:
    just backend install
    just client install

# Full TypeScript backend gate (typecheck + tests + worker build)
check:
    just backend check

# Full monorepo gate (crypto core + backend + client)
check-all:
    just core check
    just backend check
    just client typecheck
    just client test
