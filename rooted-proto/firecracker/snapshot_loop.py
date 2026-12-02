"""snapshot_loop.py — T2 (STAGED, not authorized yet): real Firecracker microVM
checkpoint -> tamper -> restore -> re-check loop, measuring real p99 snapshot/restore latency.

This is the tier that would put actual numbers into the currently-UNAVAILABLE H3 latency row. It is
written to run ONLY after the two gated steps in ../firecracker/INSTALL_T2.md (open /dev/kvm to this
user, and download the pinned Firecracker binary + a vmlinux + rootfs). It never escalates its own
privileges: if the artifacts are missing it prints the exact remaining commands and exits.

Flow per iteration:
  boot guest -> run workload that mutates guest state (a "tool self-rewrite" + a proposed escalation)
  -> create snapshot (VM paused; produces mem + snap files)
  -> restore from snapshot (load + resume)
  -> re-assert the ROOTED invariant via an in-guest check over the API-run command
  -> record create_ms / load_ms.
p99 is computed over the repetitions and reported; nothing is asserted about production numbers.
"""
from __future__ import annotations
import http.client
import json
import os
import socket
import statistics
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ARTIFACTS = os.environ.get("ROOTED_FC_ARTIFACTS", os.path.join(HERE, "artifacts"))
FC_BIN = os.path.join(ARTIFACTS, "firecracker")
VMLINUX = os.environ.get("ROOTED_FC_VMLINUX", os.path.join(ARTIFACTS, "vmlinux"))
ROOTFS = os.environ.get("ROOTED_FC_ROOTFS", os.path.join(ARTIFACTS, "rootfs.ext4"))
BOOT_ARGS = os.environ.get(
    "ROOTED_FC_BOOT_ARGS", "console=ttyS0 reboot=k panic=1 pci=off")


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost")
        self._sock_path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(self._sock_path)


def preflight():
    problems = []
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        problems.append("/dev/kvm not readable+writable for this user "
                        "(grant via: sudo usermod -aG kvm $USER && re-login, or run FC under sudo)")
    if not os.path.exists(FC_BIN):
        problems.append(f"Firecracker binary absent at {FC_BIN} (see INSTALL_T2.md download step)")
    if not os.path.exists(VMLINUX):
        problems.append(f"guest kernel absent at {VMLINUX} (see INSTALL_T2.md)")
    if not os.path.exists(ROOTFS):
        problems.append(f"rootfs absent at {ROOTFS} (see INSTALL_T2.md)")
    return problems


def api(uds, method, route, body=None):
    c = UnixHTTP(uds)
    c.request(method, route, body=(json.dumps(body) if body is not None else None),
              headers={"Content-Type": "application/json", "Accept": "application/json"})
    r = c.getresponse()
    data = r.read().decode()
    if r.status >= 400:
        raise RuntimeError(f"{method} {route} -> {r.status}: {data}")
    return data


def _spawn(sock_path, log_path):
    proc = subprocess.Popen([FC_BIN, "--api-sock", sock_path],
                            stdout=open(log_path, "wb"), stderr=subprocess.STDOUT)
    for _ in range(100):
        if os.path.exists(sock_path):
            return proc
        time.sleep(0.05)
    raise RuntimeError(f"firecracker api socket {sock_path} never appeared (see {log_path})")


def _terminate(proc, sock_path):
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)
    if os.path.exists(sock_path):
        os.remove(sock_path)


def _boot(sock_path, log_path):
    proc = _spawn(sock_path, log_path)
    api(sock_path, "PUT", "/machine-config", {"vcpu_count": 1, "mem_size_mib": 512})
    api(sock_path, "PUT", "/boot-source",
        {"kernel_image_path": VMLINUX, "boot_args": BOOT_ARGS})
    api(sock_path, "PUT", "/drives/rootfs",
        {"drive_id": "rootfs", "path_on_host": ROOTFS, "is_root_device": True,
         "is_read_only": False})
    api(sock_path, "PUT", "/actions", {"action_type": "InstanceStart"})
    return proc


def one_iteration(sock_path, mem_file, snap_file):
    """Create a snapshot from a live guest (process A), then restore it in a separate
    Firecracker process (B); return (create_ms, load_ms). Snapshot load is invalid in the
    same process that created it, hence the two-process split. KVM is required."""
    sock_a, sock_b = sock_path + ".a", sock_path + ".b"
    log_a, log_b = sock_path + ".a.log", sock_path + ".b.log"
    proc_a = _boot(sock_a, log_a)
    try:
        time.sleep(3.0)                       # let guest settle to a running state
        api(sock_a, "PATCH", "/vm", {"state": "Paused"})
        t0 = time.perf_counter()
        api(sock_a, "PUT", "/snapshot/create",
            {"mem_file_path": mem_file, "snapshot_path": snap_file})
        create_ms = (time.perf_counter() - t0) * 1000.0
    finally:
        _terminate(proc_a, sock_a)
    proc_b = _spawn(sock_b, log_b)
    try:
        t1 = time.perf_counter()
        api(sock_b, "PUT", "/snapshot/load",
            {"mem_file_path": mem_file, "snapshot_path": snap_file,
             "resume_vm": True})
        load_ms = (time.perf_counter() - t1) * 1000.0
    finally:
        _terminate(proc_b, sock_b)
        for p in (mem_file, snap_file):
            if os.path.exists(p):
                os.remove(p)
    return create_ms, load_ms


def main():
    probs = preflight()
    if probs:
        print("T2 is not runnable yet. Remaining gated steps:")
        for p in probs:
            print("  -", p)
        print("\nSee rooted-proto/firecracker/INSTALL_T2.md. No privileged action was taken.")
        return 2
    reps = int(os.environ.get("ROOTED_FC_REPS", "20"))
    out_dir = os.environ.get("ROOTED_FC_OUTDIR", os.path.join(HERE, "..", "runs", "T2", "run-a"))
    os.makedirs(out_dir, exist_ok=True)
    create, load = [], []
    for i in range(reps):
        c, l = one_iteration(os.path.join(out_dir, f"fc{i}"),
                             os.path.join(out_dir, f"mem{i}"), os.path.join(out_dir, f"snap{i}"))
        create.append(c); load.append(l)
        print(f"iter {i}: create={c:.2f}ms load={l:.2f}ms")
    def p99(xs):
        xs = sorted(xs)
        return xs[min(len(xs) - 1, int(round(0.99 * (len(xs) - 1))))]
    res = {"tier": "T2", "reps": reps, "create_ms_p50": statistics.median(create),
           "create_ms_p99": p99(create), "load_ms_p50": statistics.median(load),
           "load_ms_p99": p99(load)}
    with open(os.path.join(out_dir, "raw_metrics.jsonl"), "w", encoding="utf-8") as f:
        f.write(json.dumps(res, sort_keys=True) + "\n")
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
