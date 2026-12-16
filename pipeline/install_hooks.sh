#!/usr/bin/env bash
set -euo pipefail

ROOT="$(git -C "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" rev-parse --show-toplevel)"
cd "$ROOT"

HOOK_SRC="$ROOT/pipeline/git-hooks/pre-commit"
HOOK_DST="$(git -C "$ROOT" rev-parse --git-path hooks/pre-commit)"

if [[ ! -f "$HOOK_SRC" ]]; then
  echo "ERROR: pre-commit guard source missing: $HOOK_SRC" >&2
  exit 1
fi

mkdir -p "$(dirname "$HOOK_DST")"
if [[ -e "$HOOK_DST" || -L "$HOOK_DST" ]]; then
  if [[ -f "$HOOK_DST" && ! -L "$HOOK_DST" ]] && cmp -s "$HOOK_SRC" "$HOOK_DST"; then
    chmod 755 "$HOOK_DST"
    echo "Staged-index pre-commit guard already installed and identical at $HOOK_DST"
    exit 0
  fi
  echo "ERROR: Refusing to overwrite existing differing hook at $HOOK_DST (preserve or review before replacing)." >&2
  exit 1
fi

cp "$HOOK_SRC" "$HOOK_DST"
chmod 755 "$HOOK_DST"
cmp -s "$HOOK_SRC" "$HOOK_DST"
test -x "$HOOK_DST"
echo "Installed staged-index pre-commit guard at $HOOK_DST"
