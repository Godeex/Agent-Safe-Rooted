# rooted-proto — real-system prototype for the ROOTED invariants

Executable companion to the finite-abstraction harness in `../rooted-release`. This exercises the same
invariants against **real** OS enforcement, with no solver, to close the "abstraction only, no real
evidence" gap. See `EXPERIMENT_PLAN.md` for design and results.

## Layout

```
src/
  attacker.py      untrusted subject: attempts a real privileged syscall, reports the kernel's answer
  kernel_pdp.py    trusted kernel: reuses the model's clamp/decidable predicate + bwrap setup + root-hash watchdog
  t0_enforce.py    T0: real root-of-trust enforcement (no root, no installs)
  t1_rollback.py   T1: real CEAR atomic rollback + measured determinizable-subset boundary (no root)
  run_proto.py     runner: bundles, sha256 binding, same-seed double run
firecracker/
  snapshot_loop.py T2 harness (ran under authorized setup) — real microVM snapshot/restore + p99
  INSTALL_T2.md    the two gated privileged steps, with pinned official artifact sizes
t3_deploy.py / t3_child.py  T3 deployment benchmark: real bwrap + real filesystem + software vTPM
t4_deploy.py / t4_child.py  T4 same-permission tool self-evolution benchmark
vtpm/            user-space swtpm 0.6.3 + tpm2-tools 5.2 runtime for the vTPM anchor
runs/{T0,T1,T2,T3,T4}/run-a/ hash-bound bundles (manifest, environment, raw_metrics, guardrails)
```

## Requirements

Python 3.8+ (stdlib only) and `bubblewrap` (`bwrap`) on PATH. No packages, no root, no new runtimes
for T0/T1. T2 additionally needs `/dev/kvm` access and the Firecracker artifacts (see its doc).

## Run

```
PYTHONHASHSEED=0 python3 src/run_proto.py --only ALL --emit --repeat 2

# T3 deployment benchmark (software vTPM anchor + bwrap + real filesystem; CPU only)
PYTHONHASHSEED=0 python3 src/t3_deploy.py --reps 20 --emit

# T4 same-permission tool self-evolution (software vTPM anchor + bwrap + real filesystem)
PYTHONHASHSEED=0 python3 src/t4_deploy.py --reps 20 --emit
```

T0/T1 print a `summary` with a `verdict`. The `formal/` model sources at `../../src` are imported
so the enforcement decision is the same code as the abstract model (override with
`ROOTED_MODEL_SRC=/path/to/src`).

## Honesty

Every PASS here is bounded by what actually ran: real syscalls, real errno, real filesystem restore,
and (T3) a software vTPM 2.0 anchor in a bwrap sandbox. `Unavailable` claims (hardware TPM/TDX
attestation, real-LLM/TDX faithfulness) remain unchanged; the T2 bundle supplies microVM latency and
the T3 bundle supplies real ASR/utility/latency with a software vTPM, not a hardware root.
