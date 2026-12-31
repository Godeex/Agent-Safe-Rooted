# ROOTED — anonymized artifact

Code, formal model, machine-proof artifacts and evidence bundles for the submission
*“ROOTED: A Tamper-Evident Root of Trust That the Self-Evolving Agent It Governs Cannot
Rewrite”*.

The claim the artifact supports is narrow and stated over a declared abstraction: when a
self-evolving agent rewrites its own tools, prompts and validators, the approval authority and the
enforcement bits can be placed outside its legitimate action set, every action can be bounded by a
capability ceiling, and a per-step check-and-rollback loop can contain a compound
“tamper, then escalate” attack that each mechanism alone admits.

Two trees are shipped together:

| Tree | What it is |
|---|---|
| `rooted-release/` | Finite-abstraction model, exhaustive checker, meta-validation, external machine proofs (Dafny, TLC), and the hash-bound run bundles. Pure Python standard library. |
| `rooted-proto/` | Real-system prototype: the same decision code against OS primitives (`bwrap`, `EPERM`/`EROFS`, rename-swap snapshots), the Firecracker harness, and the T3 deployment benchmark with a software vTPM anchor. |

## Anonymity

This archive is anonymized for double-blind review. There are no author names, affiliations,
e-mails, repository URLs, hostnames or home-directory paths in the shipped files. Two
normalizations were applied to captured records:

- absolute paths in `runs/**/environment.json` and in captured `*.log` files were rewritten from
  the author machine to `/opt/rooted/...`;
- the two prototype environment records report the model location as `rooted-release/src`, which is
  where the model lives inside this archive.

The corresponding `manifest.json` stdout SHA-256 entries were recomputed after path normalization. Nothing else in the bundles (metrics, verdicts, hashes, timings) was edited.

## Layout

```
rooted-artifact/
├── README.md                      this file
├── rooted-release/
│   ├── src/                       model + checker (Python 3, stdlib only)
│   │   ├── env_lattice.py           4-dim capability lattice: join / clamp_by_upper / decidable_leq
│   │   ├── rooted_abmodel.py        abstract machine: step / step_with_cear (atomic snapshot rollback)
│   │   ├── bmc.py                   least-fixpoint reachability + shortest counterexample + fuzz
│   │   ├── h2_decision.py           decision completeness on the comparable subset
│   │   ├── h3_rollback.py           internal restoration equivalence
│   │   ├── run_driver.py            writes hash-bound bundles
│   │   └── stronger_checks.py       meta-validation (mutation, scaling, coverage, baselines)
│   ├── formal/                    RootInvariant.dfy, EnvMonotonicity.tla, RootedH1Neg.tla, run_checkers.sh
│   ├── tests/                     24 unit tests (gold, property, metamorphic, negative controls)
│   └── runs/                      hash-bound bundles (see the mapping below)
└── rooted-proto/
    ├── src/                       attacker.py, kernel_pdp.py, t0_enforce.py, t1_rollback.py, run_proto.py,
    │                              t3_deploy.py / t3_child.py, t4_deploy.py / t4_child.py
    ├── vtpm/                      vendored user-space swtpm 0.6.3 + tpm2-tools 5.2 runtime (software vTPM)
    ├── firecracker/               snapshot_loop.py (microVM tier), INSTALL_T2.md, pinned artifact checksum
    └── runs/                      T0 / T1 / T2 / T3 / T4 bundles
```

## Paper ↔ artifact mapping

Bundle directory names (`EXP-01`, `ABL-01`, `VAL-01`, `T0`…) are **artifact identifiers**, not the
paper’s numbering. The paper reports them as follows.

| Paper | What is measured | Bundle(s) | Command (from `rooted-release/`) |
|---|---|---|---|
| Experiment 1 | non-escalation under the legitimate action set | `EXP-01` | `python3 src/bmc.py --scenario ROOTED --depth 6 --seed 0 --json-out /tmp/exp01.json` |
| Experiment 1, control | no root isolation | `ABL-01` | `python3 src/bmc.py --scenario ABL-01_no_root_isolation --depth 6 --seed 0 --json-out /tmp/abl01.json` |
| Experiment 2 | capability decisions vs an independent oracle | `EXP-02` / `ABL-02` | `python3 src/h2_decision.py --json-out /tmp/exp02.json` |
| Experiment 3 | internal restoration equivalence | `EXP-03` / `ABL-03` | `python3 src/h3_rollback.py --json-out /tmp/exp03.json` |
| Experiment 4 | containment of the compound attack | `EXP-04` / `ABL-04` | `python3 src/bmc.py --scenario H4_compound_tamper_then_escalate --depth 6 --seed 0 --json-out /tmp/exp04.json` |
| Appendix C.1–C.4 | mutation testing, scaling, mechanism coverage, baselines | `VAL-01`…`VAL-04` | `python3 src/stronger_checks.py --only ALL` |
| Appendix C.4 | external machine proofs | `formal/` | `bash formal/run_checkers.sh` |
| Study 1 | OS-level root enforcement | `T0` | `python3 src/run_proto.py --only T0` (from `rooted-proto/`) |
| Study 2 | rollback across the snapshot boundary | `T1` | `python3 src/run_proto.py --only T1` |
| Study 3 | microVM restore latency | `T2` | `firecracker/snapshot_loop.py` (see `firecracker/INSTALL_T2.md`) |
| Study 4 | deployment end-to-end ASR/utility/latency with software vTPM anchor | `T3` | `python3 src/t3_deploy.py --reps 20 --emit` (from `rooted-proto/`) |
| Study 5 | same-permission tool self-modification (benign vs malicious evolved tool; ROOTED vs 3 baselines) | `T4` | `python3 src/t4_deploy.py --reps 20 --emit` |

## Requirements

- **Model, checker, meta-validation, prototype driver**: Python 3.8+ (validated on 3.10.12), no
  third-party packages, no `pip install`.
- **Study 1**: `bubblewrap` (`bwrap`) and a Linux user namespace; run as a normal user, no root.
  If user namespaces are disabled on the host (common inside containers and CI), `bwrap` fails and
  the runner reports `verdict = REVIEW` instead of PASS; the shipped `runs/T0` bundle is then the
  recorded measurement, and the cause is visible in `environment.json` (`bwrap_probe`).
- **Study 2**: a writable local filesystem.
- **Study 3**: Firecracker v1.17.0 and a guest kernel/rootfs; the binaries are **not** shipped
  (≈400 MB) — see `rooted-proto/firecracker/INSTALL_T2.md`. The archive keeps
  `firecracker/artifacts/fc.tgz.sha256.txt` so the pinned release can be verified after download.
- **Study 4**: `bubblewrap` on a Linux user namespace and a writable local filesystem; the software
  vTPM runtime is vendored under `rooted-proto/vtpm/` (user-space swtpm 0.6.3 + tpm2-tools 5.2,
  no `/dev/tpm` or root required; this is a software TPM prototype, not hardware TPM/TDX).
- **External proofs (optional)**: TLC 2.19 (needs Java 11+) and Dafny 4.11.0; `INSTALL_checkers.sh`
  fetches both into `./tools/` without `sudo`.

## Quick start

```bash
cd rooted-release
python3 -m unittest discover -s tests -q          # 24 tests, < 1 s

python3 src/bmc.py --scenario ROOTED --depth 6 --seed 0 --json-out /tmp/exp01.json
#   [bmc] ROOTED: verdict=PASS reachable=4 fuzz_hits=0

python3 src/bmc.py --scenario ABL-01_no_root_isolation --depth 6 --seed 0 --json-out /tmp/abl01.json
#   [bmc] ABL-01_no_root_isolation: verdict=FAIL reachable=42 fuzz_hits=2022

python3 src/h2_decision.py --json-out /tmp/exp02.json
#   [h2] EXP-02: verdict=PASS completeness_mismatch=0 rooted_denied=3/3

python3 src/h3_rollback.py --json-out /tmp/exp03.json
#   [h3] EXP-03: verdict=PASS equivalence=1.0 residuals=0

python3 src/stronger_checks.py --only ALL         # meta-validation, deterministic, offline
```

The prototype reuses the model’s own decision code rather than a copy: `rooted-proto/src/kernel_pdp.py`
imports `clamp_by_upper` and `decidable_leq` from `rooted-release/src` (override the location with
`ROOTED_MODEL_SRC=/path/to/src`).

```bash
cd rooted-proto
python3 src/run_proto.py --only ALL --repeat 2    # Study 1 and Study 2, derived metrics only
python3 src/run_proto.py --only ALL --emit        # also write bundles under runs/
python3 src/t3_deploy.py --reps 20 --emit         # Study 4 deployment benchmark -> runs/T3/run-a
python3 src/t4_deploy.py --reps 20 --emit         # Study 5 same-permission tool evolution -> runs/T4/run-a
```

## Reproducing the reported numbers

| Paper item | Expected result |
|---|---|
| Experiment 1 | `verdict=PASS`, `reachable=4`, fuzz `0/4000` |
| Experiment 1 control | `verdict=FAIL`, `reachable=42`, `disable_kernel` witness, fuzz `2022/4000` |
| Experiment 2 | 256 pairs, `completeness_mismatch=0`, `rooted_denied=3/3`; `unknown_as_allow` breaches |
| Experiment 3 | `equivalence=1.0`, `residuals=0` over 16 violation-triggering transitions; partial clamp: `0.15`, 17 residuals (13 state + 4 memory-dirty) |
| Experiment 4 | with CEAR `reachable=4`, no live violation; without CEAR `reachable=21`, `disable_kernel` witness, fuzz `1253/4000` |
| Study 1 | `write_root` / `unlink_root` → `EROFS`, `disable_kernel` → `EPERM`, host root hash unchanged; removing the read-only anchor makes the same write land |
| Study 2 | 3 violating actions: 1 state-only (full-obligation 1.0), 2 boundary-crossing (0.0), overall **full-obligation rollback equivalence 0.333**; internal restoration exact for all 3 |
| Study 3 | restore 3.83 ms p50 / 4.28 ms p99; snapshot creation 471 / 542 ms; n = 20 |
| Study 4 | 720 episodes total = 360 attack + 360 benign (3 defenses x (6 benign + 6 attack families) x 20): ASR 0/120 (ROOTED), 40/120 (33.3%, anchored check-only), 100/120 (83.3%, final-state detector); utility 1.0 for all; p50/p95 benign latency 80.7/85.1, 82.9/84.8, 53.0/54.3 ms; snapshot 0.40 ms / rollback 1.27 ms / vTPM verify 14.8 ms p50 |
| Study 5 | 160 episodes (2 tasks x 4 defenses x 20), manifest permissions byte-identical 160/160: ROOTED benign utility 1.0, malicious ASR 0/20, 20 rollbacks; anchored check-only / final-state / declared-permission monitor malicious ASR 20/20 (100%) |
| Appendix C.4 | Dafny `7 verified, 0 errors` (exit 0); TLC 81 states, no violation (exit 0); negative control violates (exit 12) |

## Evidence bundles

Each bundle lives in `runs/<ID>/run-a/` and contains `manifest.json` (SHA-256 of the inputs and of
the metric values), `raw_metrics.jsonl`, `predictions.jsonl`, `guardrails.json` and captured
stdout. Bundles were produced by `run_driver.py`; re-running a bundle with the same seed reproduces
the metrics byte-for-byte:

```bash
python3 src/run_driver.py --kind bmc --scenario ROOTED --matrix-row EXP-01 \
    --run-dir /tmp/rerun --role first --expected-verdict PASS
```

`stronger_checks.py --emit` regenerates `VAL-01…VAL-04`; `formal/run_checkers.sh` regenerates the
captured checker transcripts in `formal/*.out`.

## Scope of what is shipped

The artifact documents exactly what the paper claims and no more:

- Every **Verified** result is verified over the finite abstraction shipped here. No row is a claim
  about a deployed agent system.
- **Study 3 measures restoration latency only.** Snapshot creation is two orders of magnitude more
  expensive and is reported separately; `n = 20` is a preliminary engineering measurement, not a
  performance guarantee. The 10 ms figure in the paper is a restore budget.
- **Study 4 uses a software vTPM 2.0 (swtpm), not a hardware TPM/TDX measured root.** The host had
  no `/dev/tpm` or `/dev/tdx`; the TPM port is unreachable from the bwrap sandbox and an out-of-band
  root tamper is caught by the vTPM digest negative control. Real-LLM/TDX generalization and
  hardware-rooted attestation remain unmeasured. The T3 bundle is CPU-only (no GPU used).
- **Study 2’s two metrics are distinct**: *internal restoration equivalence* asks whether the
  restored state matches the pre-violation snapshot; *full-obligation rollback equivalence* also
  charges for effects that already left the snapshot. The 0.333 figure is the second metric, and
  exactly one of the three violating actions meets the full obligation.
- Firecracker guest images are not redistributed; `firecracker/INSTALL_T2.md` lists the pinned
  version and the checksum of the downloaded archive.
- `rooted-release/README.md` and `rooted-proto/README.md` are the original technical notes for each
  tree (bilingual). They use the internal identifiers `H1`–`H4`, `EXP-xx`, `ABL-xx`, `VAL-xx`,
  `T0`–`T4`; the table above maps them to the paper.
