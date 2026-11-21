#!/usr/bin/env bash
set -euo pipefail
SRC=/src; WORK=/work
rsync -a --delete \
  --exclude '_build' --exclude '.dune-cache' --exclude '.git' \
  --exclude '*.vo' --exclude '*.glob' --exclude '*.vok' --exclude '*.vos' \
  --exclude '*.aux' --exclude '*.v.d' --exclude '.coqdeps.d' \
  --exclude 'Makefile.coq' \
  "$SRC"/ "$WORK"/
cd "$WORK"
eval "$(opam env --switch=ocaml --set-switch)"
exec "$@"
