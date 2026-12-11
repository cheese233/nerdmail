# NerdMail monorepo command runner
# Subrepos are mounted as `just` modules (e.g. `just core check`, `just worker build`, `just infra preview`).
# Uses `wslc` on Windows and `docker` on Linux/macOS (override via CONTAINER_CLI).

set shell := ["bash", "-euo", "pipefail", "-c"]
set windows-shell := ["pwsh.exe", "-NoLogo", "-Command"]

# Crypto core (OCaml + Coq + C SIMD + WASI)
mod core
# Cloudflare Worker backend (Vite+ + @cloudflare/vite-plugin)
mod worker 'apps/worker'
# Pulumi TypeScript IaC (Cloudflare + AWS SES)
mod infra

# List all available recipes (including subrepos)
default:
    @just --list --list-submodules

# Install workspace dependencies
install:
    pnpm install

# Typecheck all TypeScript workspace packages
typecheck:
    pnpm -r typecheck

# Run all TypeScript unit and integration tests
test:
    pnpm test

# Run tests for a single @nerdmail/<pkg> workspace package
test-pkg pkg:
    pnpm --filter "@nerdmail/{{pkg}}" test

# Build Cloudflare Worker bundle via Vite+
build:
    just worker build

# Start local Cloudflare Worker dev server via Vite+
dev:
    just worker dev

# Start browser PWA + Service Worker dev server
dev-web:
    pnpm dev:web

# Build browser PWA + Service Worker bundle
build-web:
    pnpm build:web

# Start Tauri v2 desktop app in dev mode
dev-desktop:
    pnpm dev:desktop

# Run Rust tests for Tauri v2 desktop backend (in-process Axum + rustls NMCA ABI)
test-desktop:
    cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml

# Full TypeScript backend gate (typecheck + tests + worker build)
check: typecheck test build

# Full monorepo gate (crypto core + TypeScript backend)
check-all:
    just core check
    just check

# Preview Pulumi infrastructure deployment (builds worker first)
preview *args:
    just infra preview {{args}}

# Deploy Cloudflare Workers + AWS SES via Pulumi (builds worker first)
deploy *args:
    just infra up {{args}}
