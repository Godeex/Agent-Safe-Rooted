#!/usr/bin/env bash
# INSTALL_checkers.sh — fetch the two external checkers used for the ROOTED H1
# machine proof (VAL-05) into ./tools/, user-space only (no sudo, no system change).
#
# Pinned to the EXACT builds that produced the recorded outputs in formal/:
#   - TLA+ Standard Tools (TLC) 2.19 of 08 Aug 2024 (rev 5a47802), 2,274,532 bytes
#   - Dafny 4.11.0+fcb2042 self-contained linux-x64 zip, 65,307,946 bytes
# The byte sizes below are checked so you know you got the same artifacts.
#
# Requirements already on this machine:
#   - Java 11+ on PATH (TLC runs on the JVM; Dafny's zip bundles its own .NET+Z3).
#
# Usage:
#   bash INSTALL_checkers.sh
# Then reproduce the proofs:
#   bash formal/run_checkers.sh
#
# Note: the GitHub release CDN can be heavily throttled; the curl flags
# (--http1.1 -L --retry -C - + a wait loop) make a flaky link resumable.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
TOOLS="$ROOT/tools"
mkdir -p "$TOOLS"

TLC_URL="https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar"
TLC_SIZE=2274532

DAFNY_URL="https://github.com/dafny-lang/dafny/releases/download/v4.11.0/dafny-4.11.0-x64-ubuntu-22.04.zip"
DAFNY_SIZE=65307946

fetch_resumable() {  # url dest expected_size
  local url="$1" dest="$2" want="$3" have
  if [ -f "$dest" ]; then
    have="$(stat -c %s "$dest" 2>/dev/null || echo 0)"
    if [ "$have" = "$want" ]; then echo "  already present ($have bytes): $dest"; return 0; fi
  fi
  echo "  downloading $url"
  for attempt in 1 2 3 4 5 6 7 8; do
    curl --http1.1 -fL --retry 3 -C - --connect-timeout 30 --max-time 600 \
      -o "$dest" "$url" || true
    have="$(stat -c %s "$dest" 2>/dev/null || echo 0)"
    if [ "$have" = "$want" ]; then echo "  ok ($have bytes)"; return 0; fi
    echo "  attempt $attempt incomplete ($have/$want bytes), retrying in 5s..."
    sleep 5
  done
  echo "  ERROR: could not complete download of $dest ($have/$want bytes)." >&2
  return 1
}

echo "== TLA+ tools (TLC 2.19) =="
fetch_resumable "$TLC_URL" "$TOOLS/tla2tools.jar" "$TLC_SIZE"

echo "== Dafny 4.11.0 =="
fetch_resumable "$DAFNY_URL" "$TOOLS/dafny.zip" "$DAFNY_SIZE"
if [ ! -x "$TOOLS/dafny-dist/dafny/dafny" ]; then
  echo "  extracting into $TOOLS/dafny-dist/ ..."
  rm -rf "$TOOLS/dafny-dist"
  mkdir -p "$TOOLS/dafny-dist"
  ( cd "$TOOLS/dafny-dist" && unzip -q ../dafny.zip )   # zip has a top-level dafny/ folder
  chmod +x "$TOOLS/dafny-dist/dafny/dafny" 2>/dev/null || true
fi

echo
echo "== versions =="
"$TOOLS/dafny-dist/dafny/dafny" --version || true
java -cp "$TOOLS/tla2tools.jar" tlc2.TLC 2>&1 | head -1 || true

echo
echo "Done. Run the machine proofs with:  bash formal/run_checkers.sh"
