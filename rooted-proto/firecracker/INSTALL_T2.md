# T2 — Firecracker microVM checkpoint/restore (STAGED, awaiting authorization)

> **STATUS UPDATE 2026-10-10: RUN.** Both gated steps were authorized by the user and executed on
> this host. Artifacts downloaded and verified (sha256 / bytes):
> - `firecracker` v1.17.0 — tarball sha256 `06094a1108ae9e82aa4c23a775aa92758f53f1175d422270d9d6162cb9ade558`
>   (from the official `.sha256.txt`, size 7,464,385 B); binary `99ad0f5cd0514a88aad0e9ae8cfdb3cc3b4ab9d190e1194602406c786b5de7a5`.
> - guest kernel `vmlinux_old.bin` (the 4.14 build; the 5.10 quickstart build does NOT attach its disk
>   under FC v1.17) sha256 `ea5e7d5cf494a8c4ba043259812fc018b44880d70bcbbfc4d57d2760631b1cd6`, 21,441,304 B.
> - `rootfs.ext4` (bionic) sha256 `18561783395b7ea15b68f03b4e64ba6dd51a73aa220e9b9e89b6ec6b63c92c95`, 314,572,800 B
>   (hash is post-run: the rw guest dirties it; snapshots are memory-only).
> - `/dev/kvm` grant: udev keeps resetting the ACL, so the run was done under `sudo` (root always has KVM).
>
> Two real harness bugs were fixed to make it boot: `boot_args` had no `root=/dev/vda`, and
> snapshot-create/load were done in a single FC process (FC forbids this) — now a two-process
> create→terminate→load flow. Probe results (which kernel/args boot) are in `probe_boot.py`.
>
> Result (n=20): restore p50=3.83ms p99=4.28ms; create p50=471ms p99=542ms.
> Bundle: `rooted-proto/runs/T2/run-a/raw_metrics.jsonl` (sha256 `6711fea244679311f09bdc1dd19c71e51b86883fafc794b2deae67c56b303f7f`).
> This is a userspace-measured single-guest latency and does NOT discharge real-LLM/TDX faithfulness.

This tier is the only one that needs privileged setup, so it is written but **not run**. Nothing here
has been installed or granted. It documents the exact, verifiable steps so a human can authorize and
execute them.

## What T2 would prove (and what it still won't)

- Would measure **real p99 snapshot-create / snapshot-load latency** on a live microVM — the number
  currently marked `Unavailable` in the H3 row of the paper.
- Would demonstrate check-then-atomic-rollback (CEAR) against a **real VM snapshot**, not just a
  userspace tree (T1 already covers the userspace-tree case with no root).
- Would still **not** prove faithfulness to a full real-LLM agent stack or to TDX/vTPM hardware roots;
  those remain out of scope regardless.

## Two gated steps (both require you)

1. **Open /dev/kvm to this user.** Current state: `/dev/kvm` exists, mode `crw-rw---- root kvm`, and
   the invoking user is **not** in the `kvm` group. One-time grant:
   ```
   sudo usermod -aG kvm "$USER"    # then re-login so the group takes effect
   ```
   (Alternative, no group change: run the harness under `sudo`.) This is the only root action.

2. **Download + verify the Firecracker binary and a guest kernel/rootfs.** Pinned from the official
   GitHub release API (queried 2026-09-21), NOT fabricated:
   ```
   URL  = https://github.com/firecracker-microvm/firecracker/releases/download/v1.17.0/firecracker-v1.17.0-x86_64.tgz
   SIZE = 7,464,385 bytes                     # cross-check with the .sha256.txt companion (97 B)
   SHA  = https://github.com/firecracker-microvm/firecracker/releases/download/v1.17.0/firecracker-v1.17.0-x86_64.tgz.sha256.txt
   ```
   Fetch and verify, then unpack into `rooted-proto/firecracker/artifacts/`:
   ```
   mkdir -p rooted-proto/firecracker/artifacts && cd rooted-proto/firecracker/artifacts
   curl -fL --retry 3 -o fc.tgz \
     https://github.com/firecracker-microvm/firecracker/releases/download/v1.17.0/firecracker-v1.17.0-x86_64.tgz
   curl -fL -o fc.tgz.sha256.txt \
     https://github.com/firecracker-microvm/firecracker/releases/download/v1.17.0/firecracker-v1.17.0-x86_64.tgz.sha256.txt
   sha256sum -c fc.tgz.sha256.txt          # must print OK before unpacking
   tar xzf fc.tgz                            # yields firecracker + jailer binaries
   ```
   A guest kernel (`vmlinux`) and a rootfs are also required. Firecracker's repo ships
   `tools/bin` helpers and the docs recommend an official CI kernel; source them from
   `https://github.com/firecracker-microvm/firecracker/tree/main/tests/fc-test` or the
   `spec.md`-referenced artifacts. **Sizes are intentionally not pre-filled** — record the verified
   `sha256sum` and byte count here after download, before running the loop.

## Run (only after both steps)

```
python3 rooted-proto/firecracker/snapshot_loop.py
```
It re-runs `preflight()` and, if anything is still missing, prints the remaining command and exits 2
without attempting any privileged operation. On success it writes
`rooted-proto/runs/T2/run-a/raw_metrics.jsonl` with `create_ms_p99` / `load_ms_p99`.

## Honesty gate for the paper

The H3 latency cell may move from `Unavailable` to a measured `p99` **only** from a
`runs/T2/run-a/raw_metrics.jsonl` produced on this machine, with its bundle hash recorded. A staged,
never-executed harness earns nothing.
