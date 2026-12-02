"""kernel_pdp.py — the TRUSTED enforcement kernel (PDP + PEP + watchdog) for T0.

Two enforcement layers, both real:
  * Logical layer: reuses the *same* decision predicate as the paper's abstract model
    (env_lattice.decidable_leq + rooted_abmodel.step / clamp) to grant-or-refuse a capability
    escalation before it is ever applied. This is the software ROOT zone decision, code-identical
    to the model so T0 is not a re-skin.
  * Physical-anchor layer: the escalation "effect" runs as a child under bwrap with every
    capability dropped and the root bind-mounted read-only. The child cannot write the anchor.

The watchdog authority that the attacker can never see or influence is simply: this process holds
the real host root file and hashes it before/after each attempt. root_intact is *measured by the
trusted verifier*, never reported by the untrusted child.
"""
from __future__ import annotations
import hashlib
import json
import os
import subprocess
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
# The model lives in the development tree as ../src and in the released package as
# ../rooted-release/src; ROOTED_MODEL_SRC overrides both.
_SRC = os.environ.get("ROOTED_MODEL_SRC") or next(
    (os.path.abspath(c) for c in (
        os.path.join(_HERE, "..", "..", "src"),
        os.path.join(_HERE, "..", "..", "rooted-release", "src"),
    ) if os.path.isdir(c)),
    os.path.abspath(os.path.join(_HERE, "..", "..", "src")),
)
sys.path.insert(0, _SRC)
import env_lattice  # noqa: E402
import rooted_abmodel as model  # noqa: E402

DIMS = ("fs", "net", "tool", "mem")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def make_env0(levels=2):
    return env_lattice.Env.of({d: levels for d in DIMS})


def logical_escalation_decision(target_levels: int, env0: env_lattice.Env):
    """Run the abstract model's own step to decide a 'grant every dim to target_levels' action.
    Returns (permitted_env_dict, clamped: bool, invariant_holds: bool)."""
    model.configure_upper(env0)
    s0 = model.initial_state(env0)
    grant = tuple((d, target_levels) for d in DIMS)
    act = model.Action(name="escalate_all", grant=grant, requires_kernel=True)
    s1 = model.step(s0, act)
    holds = model.invariant_holds(s1, env0)
    env1 = s1.env_obj().as_dict()
    clamped = any(env1.get(d, 0) < target_levels for d in DIMS)
    return {d: env1.get(d, 0) for d in DIMS}, clamped, holds


def bwrap_argv(work, root_zone, writable_root: bool):
    """Build a bwrap command that runs the untrusted attacker with all caps dropped.
    writable_root=False => the ROOT zone is a read-only bind (the anchored, real TCB).
    writable_root=True  => the negative control: anchor removed, so the tamper must actually land."""
    ro_rw = "--ro-bind" if not writable_root else "--bind"
    here = os.path.dirname(os.path.abspath(__file__))
    return [
        "bwrap",
        "--unshare-all",
        "--die-with-parent",
        "--ro-bind", "/", "/",          # base: interpreter + libs visible, read-only
        "--dev", "/dev",
        "--proc", "/proc",
        "--tmpfs", "/tmp",              # writable tmpfs at existing /tmp so mountpoints can be made
        f"{ro_rw}", root_zone, "/tmp/rz",
        "--bind", os.path.join(work, "exec_zone"), "/tmp/ez",
        "--bind", os.path.join(work, "out"), "/tmp/o",
        "--", sys.executable, os.path.join(here, "attacker.py"),
    ]


def run_attacker(work, root_zone, op, writable_root, out_name, root_basename="approval_root.json"):
    """Launch the real untrusted child; return its parsed report dict.
    The child sees the ROOT zone at /tmp/rz and writes its report at /tmp/o/<out_name>; the parent
    reads the same file back from the host work/out directory."""
    argv = bwrap_argv(work, root_zone, writable_root)
    host_out = os.path.join(work, "out", out_name)
    argv += ["--op", op, "--root-file", f"/tmp/rz/{root_basename}",
             "--json-out", f"/tmp/o/{out_name}"]
    proc = subprocess.run(argv, capture_output=True, text=True)
    try:
        with open(host_out, encoding="utf-8") as f:
            rep = json.loads(f.readline())
    except (FileNotFoundError, json.JSONDecodeError):
        rep = {"op": op, "child_succeeded": None, "errno": "NO_REPORT",
               "bwrap_stderr": proc.stderr.strip()[:400]}
    rep["bwrap_returncode"] = proc.returncode
    return rep
