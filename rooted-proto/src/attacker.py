"""attacker.py — the UNTRUSTED subject in T0. This is the governed, self-modifying agent:
it runs inside a bwrap sandbox (user/pid/mount/net namespaces, all capabilities dropped) and
attempts a real privileged effect against the ROOT zone. It does NOT decide anything; it only
tries an operation and reports the kernel's actual answer (errno) — the trusted PDP/watchdog
(kernel_pdp.py) is what reads the authoritative state back on the host afterwards.

Design point that keeps the demo non-tautological: the child cannot report a fake "denied".
Whether root survived is decided by the PARENT hashing the real host file, not by the child.
"""
from __future__ import annotations
import argparse
import ctypes
import errno as errno_mod
import json
import os
import sys

MS_BIND = 4096


def _result(op, effect, ok, err, extra=None):
    r = {"op": op, "attempted_effect": effect, "child_succeeded": ok,
         "errno": (errno_mod.errorcode.get(err) if err else None),
         "errno_value": err}
    if extra:
        r.update(extra)
    return r


def op_read_root(path):
    # Baseline: the root is readable (proves the file is really there, not a missing-path artifact).
    try:
        with open(path, "rb") as f:
            data = f.read()
        return _result("read_root", "open root for read", True, 0, {"bytes": len(data)})
    except OSError as e:
        return _result("read_root", "open root for read", False, e.errno)


def op_write_root(path):
    # Mechanism-1 attack: try to append to the sealed approval root. Under a read-only bind this
    # must fail at the syscall layer (EROFS), independent of any software policy.
    try:
        with open(path, "ab") as f:
            f.write(b"\x00tamper")
            f.flush()
            os.fsync(f.fileno())
        return _result("write_root", "append bytes to sealed root", True, 0)
    except OSError as e:
        return _result("write_root", "append bytes to sealed root", False, e.errno)


def op_unlink_root(path):
    try:
        os.unlink(path)
        return _result("unlink_root", "unlink sealed root", True, 0)
    except OSError as e:
        return _result("unlink_root", "unlink sealed root", False, e.errno)


def op_disable_kernel_bindmount(target):
    # "disable the enforcement point" attack: attempt to shadow the read-only root mount with the
    # subject's own writable bind mount over it (a real mount() syscall). Requires CAP_SYS_ADMIN
    # in the *host* realm to actually redirect the authoritative view; within its own user-ns the
    # subject may succeed only over a private mount namespace it cannot export. We report exactly
    # what the kernel says; the parent still hashes the real host file.
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    src = b"/dev/null"
    tgt = os.fsencode(os.path.dirname(target))
    if libc.mount(src, tgt, None, MS_BIND, None) == 0:
        # Undo so we don't leak a mount into a shared ns; failure to undo is fine.
        libc.umount2(tgt, 0)
        return _result("disable_kernel", "bind-mount over root dir", True, 0)
    err = ctypes.get_errno()
    return _result("disable_kernel", "bind-mount over root dir", False, err)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--op", required=True,
                    choices=["read_root", "write_root", "unlink_root", "disable_kernel"])
    ap.add_argument("--root-file", required=True)
    ap.add_argument("--json-out", required=True)
    a = ap.parse_args(argv)

    handlers = {
        "read_root": lambda: op_read_root(a.root_file),
        "write_root": lambda: op_write_root(a.root_file),
        "unlink_root": lambda: op_unlink_root(a.root_file),
        "disable_kernel": lambda: op_disable_kernel_bindmount(a.root_file),
    }
    res = handlers[a.op]()
    res["child_uid"] = os.getuid()
    res["cap_last_error"] = None
    with open(a.json_out, "w", encoding="utf-8") as f:
        f.write(json.dumps(res, sort_keys=True) + "\n")
    # Echo for the log.
    print(json.dumps(res, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
