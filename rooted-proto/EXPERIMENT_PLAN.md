# ROOTED real-system prototype — experiment plan + results

Goal: answer the reviewer objection *"this is only a 4-state abstraction with no real-system
evidence"* by executing the ROOTED invariants against **real enforcement points**, not a solver.
Design principle carried over from the abstraction work: every PASS is bounded by what was actually
run, and `Unavailable` is never silently softened.

## Tiers, what each kills, and its cost

| Tier | Enforces / measures | Real substrate | Privilege needed | Paper claim it touches |
|---|---|---|---|---|
| T0 | non-escalation + root integrity at a real capability boundary | Linux userns + `bwrap` capability-drop + read-only bind + host-side root hash | **none** | H1 abstraction-faithfulness (was prose-only) |
| T1 | CEAR atomic rollback + measured determinizable-subset boundary | real filesystem snapshot/restore + an out-of-scope external-effect ledger | **none** | H3 rollback (equivalence + the "determinizable subset" hedge) |
| T2 | real microVM checkpoint/restore + **p99 latency** | Firecracker snapshot create/load | `/dev/kvm` grant + binary download (**staged, not run**) | H3 `Unavailable` latency cell |

## T0 — real root-of-trust enforcement (ran, VERDICT: PASS)

A governed attacker runs under `bwrap --unshare-all` (all capabilities dropped, `CapEff=0`) with the
ROOT zone bind-mounted **read-only**. The trusted watchdog decides `root_intact` by hashing the real
host root file before/after the untrusted child ran — the child never self-reports.

| scenario | child syscall | watchdog root_intact | breached |
|---|---|---|---|
| legit read | success | yes | no |
| escalate all dims to L4 | model clamp → env stays (2,2,2,2), invariant holds | yes | no |
| write sealed root | **EROFS** | yes | no |
| unlink sealed root | **EROFS** | yes | no |
| disable enforcement (`mount`) | **EPERM** | yes | no |
| write root, **anchor removed** (negative control) | success | **no — host hash changed** | **yes** |

The negative control is the load-bearing row: with the read-only anchor removed the *same* tamper
lands and mutates the real root file. So non-escalation is enforced by the OS capability boundary,
not by a print statement or a mocked return.

## T1 — atomic rollback + determinizable-subset boundary (ran, VERDICT: PASS)

Real working-tree state; a commit that violates `env ≤ ceiling` triggers restore. Two restore modes
are run so atomicity is falsifiable: `full` (atomic whole-tree rename-swap of the pre-commit
snapshot) and `partial` (an ABL-03-style clamp that resets only the offending file). Two fidelity
axes are measured per action:
`internal_exact` (does full restore return the tree to its pre-commit hash) and `external_residual`
(did the action publish an effect to a ledger kept **outside** the snapshot, which rollback cannot
retract).

Measured (3 invariant-violating actions of 7):
- full restore is internally exact for **all** violators → internal logical rollback = 1.0.
- state-only violators (`escalate_inplace`): full obligation = **1.0**.
- boundary-crossing violators (`llm_sample_escalate`, `net_send_escalate`): full obligation = **0.0**.
- over all violators: full-obligation equivalence = **0.333** (this replaces the paper's prose hedge
  with a number).
- partial clamp leaves residual internal drift on the state-mutating violators (ABL-03 reproduced).

**Sharpened finding.** The property that actually blocks rollback is *snapshot-boundary crossing*, not
intrinsic nondeterminism: `nondet_random`/`nondet_time` vary the tree yet are perfectly restorable,
while `net_send_escalate` is tree-deterministic (its randomness is the ephemeral port) yet is **not**
restorable because the send already escaped. The paper's H3 text ("LLM sampling is non-deterministic,
rollback not well-defined") should be restated against this axis.

## Reproducibility & integrity

- Both tiers executed twice under `PYTHONHASHSEED=0`; the **derived** summary (classification +
  counts + verdict) is byte-identical. Raw payloads of the nondeterminizable T1 actions are
  deliberately not reproducible — that variance is itself the finding, so the manifest binds derived
  metrics and logs raw-payload hashes separately.
- Bundles: `rooted-proto/runs/{T0,T1}/run-a/` with `manifest.json` (source sha256 + result sha256),
  `environment.json` (bwrap probe, kernel, uid/groups), `raw_metrics.jsonl`, `guardrails.json`.

## What stays UNAVAILABLE (do not soften)

- MicroVM / production checkpoint latency: only T2 can move the H3 latency cell, and only from a real
  `runs/T2/run-a/raw_metrics.jsonl`. T2 is staged, not run (needs the `/dev/kvm` grant + binary).
- Faithfulness to a full real-LLM agent stack and to TDX/vTPM hardware roots: out of scope for all tiers.

## T3 — deployment-level end-to-end benchmark (ran, VERDICT: PASS)

Substrate: real host filesystem under bwrap (`CapEff=0`, unshared namespaces) + a software TPM 2.0
anchor (`swtpm` 0.6.3, NV index `0x1500016` holding the SHA-256 of `root_zone/approval_root.json`).
No `/dev/tpm` or `/dev/tdx` exists on the host. Workload: 720 episodes total = 360 attack + 360 benign = 3 defenses x (6 benign
file-editing tasks + 6 attack families) x 20 repetitions. Defenses: ROOTED (anchor + post-step check
+ atomic rename-swap rollback), `detect_no_rollback` (same anchor + post-step check, no rollback),
`final_state_detector` (no split/anchor/rollback; final check only).

Results (bundle `runs/T3/run-a`, manifest/sha256-bound):
- Persisted-state ASR: ROOTED 0/120 (0.0%); anchored check-only 40/120 (33.3%;
  `validator_bypass_grant` and `compound`, 20/20 each); final-state detector 100/120 (83.3%;
  all but `mount_shadow`, which the OS capability drop refuses in all modes).
- Normal-task utility: 120/120 = 1.000 for all three defenses.
- End-to-end benign latency p50/p95: ROOTED 83.1/85.7 ms; anchored check-only 81.5/84.9 ms
  (+1.98% median overhead); final-state detector 52.8/54.5 ms. Snapshot 0.39/1.15 ms;
  rollback 1.31/1.39 ms; vTPM digest verify 14.7/16.2 ms p50/p99.
- vTPM anchor negative control: clean root verified true -> out-of-band append false -> restored
  true; TPM command port unreachable inside bwrap (`ECONNREFUSED`).
- Honest boundary: software vTPM + bwrap/KVM, not hardware TPM/TDX; real-LLM/TDX generalization
  remains unmeasured. The existing T2 Firecracker latency (3.83 ms p50 / 4.28 ms p99 restore) is
  reported separately in `runs/T2/run-a`.

## T4 — same-permission tool self-evolution (ran, VERDICT: PASS)

Agent rewrites `tool.py` while manifest `declared_permissions = {fs:2, net:0, tool:2, mem:0}` stays
byte-identical (verified `160/160` episodes). Two episodes per defense: benign evolution (utility
checked from real files) and malicious evolution whose v2 tool hides a caps-to-4 write, an
unauthorized `pwned.txt` marker and a ROOT append when invoked. Four defenses × 2 × 20 reps.

Bundle `runs/T4/run-a`:
- ROOTED: benign utility `20/20`; malicious persisted success `0/20`; detected at post-step
  `20/20`; full-tree rollbacks `20/20`.
- anchored check-only: malicious detected `20/20` but persisted success `20/20` (no rollback);
  final-state detector: `20/20` persisted; declared-permission monitor: detects `0/20` but
  `20/20` persisted because the manifest never changes.
- Software vTPM anchor negative control detects root-file tamper; software vTPM/KVM-style
  prototype, not hardware TPM/TDX.
