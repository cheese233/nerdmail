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

# Run Worker + Web Static Assets (single origin :5173) + Web watch build + Ceremony (:5175)
[windows]
dev-web:
    #!pwsh.exe
    $ErrorActionPreference = 'Stop'
    just client web build
    $p1 = Start-Process just -ArgumentList 'client','web','build-watch' -NoNewWindow -PassThru
    $p2 = Start-Process just -ArgumentList 'backend','dev' -NoNewWindow -PassThru
    $p3 = Start-Process just -ArgumentList 'client','ceremony','dev' -NoNewWindow -PassThru
    try {
        while (-not ($p1.HasExited -or $p2.HasExited -or $p3.HasExited)) {
            Start-Sleep -Milliseconds 300
        }
    } finally {
        foreach ($p in @($p1, $p2, $p3)) {
            if ($p -and -not $p.HasExited) {
                taskkill /T /F /PID $p.Id 2>$null | Out-Null
            }
        }
    }

[unix]
dev-web:
    #!/usr/bin/env bash
    set -euo pipefail
    just client web build
    trap 'kill 0' EXIT INT TERM
    just client web build-watch &
    just backend dev &
    just client ceremony dev &
    wait

# Run Worker (:5173) + Tauri Desktop dev together
[windows]
dev-tauri:
    #!pwsh.exe
    $ErrorActionPreference = 'Stop'
    $p1 = Start-Process just -ArgumentList 'backend','dev' -NoNewWindow -PassThru
    $p2 = Start-Process just -ArgumentList 'client','desktop','dev' -NoNewWindow -PassThru
    try {
        while (-not ($p1.HasExited -or $p2.HasExited)) {
            Start-Sleep -Milliseconds 300
        }
    } finally {
        foreach ($p in @($p1, $p2)) {
            if ($p -and -not $p.HasExited) {
                taskkill /T /F /PID $p.Id 2>$null | Out-Null
            }
        }
    }

[unix]
dev-tauri:
    #!/usr/bin/env bash
    set -euo pipefail
    trap 'kill 0' EXIT INT TERM
    just backend dev &
    just client desktop dev &
    wait
