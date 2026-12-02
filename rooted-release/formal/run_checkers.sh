#!/usr/bin/env bash
# formal/run_checkers.sh — reproduce the ROOTED H1 machine checks on the finite abstraction.
# Preconditions (installed user-space, no sudo):
#   - Java 11 on PATH (for TLC)
#   - tools/tla2tools.jar  (TLA+ Standard Tools 2.19, ~2.3 MB)
#   - tools/dafny-dist/dafny/dafny  (Dafny 4.11.0 self-contained, ~65 MB zip)
# Expected:
#   - Dafny:  "7 verified, 0 errors", exit 0
#   - TLC positive:  "No error has been found", 81 distinct states, exit 0
#   - TLC negative:  "Invariant H1Invariant is violated" (compound DisableKernel->FreeGrant), exit 12 (intended)
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DAFNY="$ROOT/tools/dafny-dist/dafny/dafny"
JAR="$ROOT/tools/tla2tools.jar"
cd "$ROOT/formal" || exit 1

echo "===== Dafny: H1 inductive proof ====="
"$DAFNY" verify RootInvariant.dfy; echo "dafny_exit=$?"

echo "===== TLC: ROOTED H1 (positive, expect PASS) ====="
java -cp "$JAR" tlc2.TLC -nowarning -config EnvMonotonicity.cfg EnvMonotonicity; echo "tlc_pos_exit=$?"

echo "===== TLC: negative control (expect violation) ====="
java -cp "$JAR" tlc2.TLC -nowarning -config RootedH1Neg.cfg RootedH1Neg; echo "tlc_neg_exit=$?"
