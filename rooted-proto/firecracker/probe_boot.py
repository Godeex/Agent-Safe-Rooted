"""probe_boot.py — one-shot: find a (kernel, boot_args) pair that boots a Firecracker
guest far enough to be paused (i.e. snapshot-able). No timings are recorded; it only
answers 'which combo boots' so snapshot_loop.py can be pointed at it. Run under sudo so
root has /dev/kvm regardless of the udev-managed ACL.

Prints a PASS/FAIL matrix and, for the first PASS, the exact ROOTED_FC_* env to reuse.
"""
from __future__ import annotations
import os
import subprocess
import sys
import time

import snapshot_loop as sl

ART = sl.ARTIFACTS
KERNELS = {
    "5.10": os.path.join(ART, "vmlinux"),
    "old-4.14": os.path.join(ART, "vmlinux_old.bin"),
}
ARGSETS = {
    "pci_off": "console=ttyS0 reboot=k panic=1 pci=off",
    "pci_off_rw": "console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw",
    "no_pci_flag": "console=ttyS0 reboot=k panic=1",
}


def try_combo(kernel_path, args, tag):
    out = os.path.join("/tmp", f"fcprobe_{tag}")
    os.makedirs(out, exist_ok=True)
    sock = os.path.join(out, "a")
    log = sock + ".log"
    proc = sl._spawn(sock + ".a", log)
    try:
        sl.api(sock + ".a", "PUT", "/machine-config", {"vcpu_count": 1, "mem_size_mib": 512})
        sl.api(sock + ".a", "PUT", "/boot-source", {"kernel_image_path": kernel_path, "boot_args": args})
        sl.api(sock + ".a", "PUT", "/drives/rootfs",
               {"drive_id": "rootfs", "path_on_host": sl.ROOTFS, "is_root_device": True, "is_read_only": False})
        sl.api(sock + ".a", "PUT", "/actions", {"action_type": "InstanceStart"})
        time.sleep(7)
        sl.api(sock + ".a", "PATCH", "/vm", {"state": "Paused"})   # success => live & snapshot-able
        return True, ""
    except Exception as e:
        tail = ""
        try:
            tail = "\n".join(open(log, errors="replace").read().splitlines()[-3:])
        except OSError:
            pass
        return False, f"{type(e).__name__}: {e} | last: {tail}"
    finally:
        sl._terminate(proc, sock + ".a")
        for p in (sock + ".a.log",):
            if os.path.exists(p):
                os.remove(p)


def main():
    print(f"rootfs={sl.ROOTFS} firecracker={sl.FC_BIN}\n")
    first_pass = None
    for kname, kpath in KERNELS.items():
        for aname, args in ARGSETS.items():
            if not os.path.exists(kpath):
                print(f"[skip] {kname}/{aname}: kernel absent {kpath}")
                continue
            ok, why = try_combo(kpath, args, f"{kname}_{aname}")
            print(f"[{'PASS' if ok else 'FAIL'}] kernel={kname:9s} args={aname:12s} {why}")
            if ok and first_pass is None:
                first_pass = (kpath, args)
    print()
    if first_pass:
        kpath, args = first_pass
        print("Use this combo:")
        print(f'  export ROOTED_FC_VMLINUX="{kpath}"')
        print(f'  export ROOTED_FC_BOOT_ARGS="{args}"')
        return 0
    print("No (kernel, boot_args) combination booted to a pausable state.")
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
