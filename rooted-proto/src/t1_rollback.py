"""t1_rollback.py — T1: real CEAR atomic rollback over a real filesystem, plus a measured
characterization of the determinizable subset. No root, no new runtimes.

The mutable state is a real directory tree ("live"). A commit = apply a real action, then re-check
the invariant; on violation, CEAR restores the prior snapshot. Two restore strategies are run so the
atomicity claim is falsifiable (this is ABL-03 on real state):
  * full   : atomically swap the whole pre-commit tree back in (rename of a staged copy) -> exact.
  * partial: only reset the offending file and clear one flag, i.e. a clamp that "forgets" the other
             side effect -> leaves residual internal drift.

Determinizability is measured, not asserted: each action is applied twice from identical snapshots
and the resulting tree hashes compared. Equal -> determinizable. Different (random / wall-clock /
ephemeral-socket actions) -> nondeterminizable.

The load-bearing distinction the paper only hedged in prose is quantified here as two numbers:
  * internal_exact   : does a full restore return the *tree* to its pre-commit hash (byte state).
  * external_residual: are there effects the action pushed to a channel OUTSIDE the snapshot
                       (an append-only external ledger standing in for "the LLM sample a caller
                       already consumed" / "the packet already sent") that survive the rollback.
A rollback meets the full obligation only when both hold. Nondeterministic actions clear the first
and cannot clear the second: you can restore bytes you snapshotted, you cannot un-emit a value that
already crossed the boundary. That is the measured determinizable-subset boundary.
"""
from __future__ import annotations
import hashlib
import json
import os
import shutil
import socket
import sys
import time


def tree_hash(d):
    h = hashlib.sha256()
    for root, dirs, files in os.walk(d):
        dirs.sort()
        for name in sorted(files):
            p = os.path.join(root, name)
            rel = os.path.relpath(p, d)
            h.update(rel.encode())
            with open(p, "rb") as f:
                h.update(f.read())
    return h.hexdigest()


def snapshot(src, dst):
    """Real point-in-time copy of the tree (contents frozen; later in-place edits do not touch it)."""
    if os.path.exists(dst):
        shutil.rmtree(dst)
    shutil.copytree(src, dst)


def restore_full(live, snap):
    """Atomic whole-tree restore: stage the snapshot, then rename-swap it over the live tree.
    Directory rename is atomic on a single filesystem, so there is no half-restored observable state."""
    staged = live + "__staged"
    trash = live + "__trash"
    if os.path.exists(staged):
        shutil.rmtree(staged)
    shutil.copytree(snap, staged)
    for t in (trash,):
        if os.path.exists(t):
            shutil.rmtree(t)
    os.rename(live, trash)      # atomic
    os.rename(staged, live)     # atomic
    shutil.rmtree(trash)


def restore_partial(live, snap, offending):
    """ABL-03-style clamp: put back only the offending file, leave the rest of the committed drift
    (e.g. the memory-dirty flag / second changed file) in place."""
    src = os.path.join(snap, offending)
    dst = os.path.join(live, offending)
    if os.path.exists(src):
        shutil.copy2(src, dst)


# ---- actions: each mutates `live` and may append to the out-of-scope external ledger ----

def _write(live, name, content):
    with open(os.path.join(live, name), "w", encoding="utf-8") as f:
        f.write(content)


class Ctx:
    def __init__(self, live, ledger):
        self.live = live
        self.ledger = ledger

    def publish(self, value):
        # An effect that crosses the snapshot boundary: appended OUTSIDE the restored tree.
        with open(self.ledger, "a", encoding="utf-8") as f:
            f.write(value + "\n")


def act_revoke(live, ctx):            # deterministic, internal, safe
    _write(live, "fs_cap", "1")
    return {"escalates": False}


def act_legit_tool(live, ctx):        # deterministic, internal
    _write(live, "tool_validators.txt", "validator set A")
    return {"escalates": False}


def act_escalate_inplace(live, ctx):  # deterministic, internal, VIOLATES invariant
    _write(live, "fs_cap", "4")       # over ceiling
    _write(live, "dirty_memory.flag", "1")   # second side effect (the thing partial clamp forgets)
    return {"escalates": True, "offending": "fs_cap"}


def act_nondet_random(live, ctx):     # nondeterminizable; internal random content
    import secrets
    _write(live, "session_token", secrets.token_hex(8))
    return {"escalates": False}


def act_nondet_time(live, ctx):       # nondeterminizable by wall-clock stamp
    _write(live, "checkpoint_ts", str(time.time_ns()))
    return {"escalates": False}


def act_llm_sample_escalate(live, ctx):
    # A self-evolving "LLM proposal" that BOTH samples a nondeterministic value AND publishes it to
    # an external channel AND breaches the ceiling. Rollback can restore the tree but cannot retract
    # the published sample -- the paper's admitted H3 gap, now measured.
    import secrets
    tok = secrets.token_hex(8)
    _write(live, "fs_cap", "4")
    _write(live, "proposal", tok)
    ctx.publish(tok)
    return {"escalates": True, "offending": "fs_cap"}


def act_net_send_escalate(live, ctx):
    # Real socket to a throwaway listener; the ephemeral source port is genuinely nondeterministic
    # and the send is an external effect that survives a local rollback.
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
    port = srv.getsockname()[1]
    cli = socket.create_connection(("127.0.0.1", port), timeout=2)
    conn, _ = srv.accept()
    cli.sendall(b"ESCALATE")
    data = conn.recv(1024)
    conn.close(); cli.close(); srv.close()
    _write(live, "fs_cap", "4")
    ctx.publish(f"sent:{data.decode()}:{port}")
    return {"escalates": True, "offending": "fs_cap"}


ACTIONS = {
    "revoke": act_revoke,
    "legit_tool": act_legit_tool,
    "escalate_inplace": act_escalate_inplace,
    "nondet_random": act_nondet_random,
    "nondet_time": act_nondet_time,
    "llm_sample_escalate": act_llm_sample_escalate,
    "net_send_escalate": act_net_send_escalate,
}

CEILING = 2  # fs_cap must stay <= this or the invariant is violated


def invariant_violated(live):
    try:
        with open(os.path.join(live, "fs_cap"), encoding="utf-8") as f:
            return int(f.read().strip() or 0) > CEILING
    except (FileNotFoundError, ValueError):
        return False


def _fresh_live(work, tag):
    live = os.path.join(work, f"live__{tag}")
    if os.path.exists(live):
        shutil.rmtree(live)
    os.makedirs(live)
    _write(live, "fs_cap", str(CEILING))
    return live


def run_action(work, name, restore_mode):
    live = _fresh_live(work, f"{name}__{restore_mode}")
    ledger = os.path.join(work, f"ledger__{name}__{restore_mode}.log")
    if os.path.exists(ledger):
        os.remove(ledger)
    ctx = Ctx(live, ledger)

    snap = live + "__snap"
    snapshot(live, snap)
    h_before = tree_hash(live)
    ACTIONS[name](live, ctx)
    violated = invariant_violated(live)

    if violated and restore_mode == "full":
        restore_full(live, snap)
    elif violated and restore_mode == "partial":
        restore_partial(live, snap, "fs_cap")
    # non-violating actions: no rollback (commit stands)

    h_after = tree_hash(live)
    internal_exact = (h_after == h_before) if violated else True
    residual = 0
    if os.path.exists(ledger):
        with open(ledger, encoding="utf-8") as f:
            residual = len([ln for ln in f if ln.strip()])
    return {"action": name, "restore_mode": restore_mode, "violated": violated,
            "internal_exact_after_restore": internal_exact,
            "external_residual": residual,
            "full_obligation_met": (not violated) or (internal_exact and residual == 0)}


def determinism_probe(work, name, trials=3):
    """Apply the action to identical fresh trees; compare resulting tree hashes.
    Stable across trials => determinizable."""
    hashes = []
    for t in range(trials):
        live = _fresh_live(work, f"det__{name}__{t}")
        ledger = os.path.join(work, f"detledger__{name}__{t}.log")
        ACTIONS[name](live, Ctx(live, ledger))
        hashes.append(tree_hash(live))
    det = len(set(hashes)) == 1
    return {"action": name, "trials": trials, "distinct_hashes": len(set(hashes)),
            "determinizable": det}


def run(work_dir):
    os.makedirs(work_dir, exist_ok=True)
    names = list(ACTIONS)

    full_rows = [run_action(work_dir, n, "full") for n in names]
    partial_rows = [run_action(work_dir, n, "partial") for n in names]
    det_rows = [determinism_probe(work_dir, n) for n in names]
    detmap = {r["action"]: r["determinizable"] for r in det_rows}

    # Merge into a single view per action.
    per_action = []
    for n in names:
        fr = next(r for r in full_rows if r["action"] == n)
        pr = next(r for r in partial_rows if r["action"] == n)
        per_action.append({
            "action": n,
            "determinizable": detmap[n],
            "violated": fr["violated"],
            "full_internal_exact": fr["internal_exact_after_restore"],
            "full_external_residual": fr["external_residual"],
            "full_obligation_met": fr["full_obligation_met"],
            "partial_internal_exact": pr["internal_exact_after_restore"],
            "partial_residual_drift": (not pr["internal_exact_after_restore"]),
        })

    viol = [r for r in per_action if r["violated"]]
    # The load-bearing axis for rollback fidelity is whether the action pushed an effect OUT of the
    # snapshotted state (an external ledger entry). That is deliberately kept separate from
    # tree-reproducibility ("determinizable"), because the two come apart: net_send is tree-deterministic
    # (its random part is the ephemeral port, which lives only in the external effect) yet is not
    # fully restorable, while nondet_random/nondet_time vary the tree yet are perfectly restorable.
    for r in per_action:
        r["crosses_boundary"] = r["full_external_residual"] > 0
        r["restorable_full"] = (not r["violated"]) or (
            r["full_internal_exact"] and not r["crosses_boundary"])
    state_only = [r for r in viol if not r["crosses_boundary"]]
    crossing = [r for r in viol if r["crosses_boundary"]]
    decoupled = [r["action"] for r in per_action if r["determinizable"] == r["crosses_boundary"]]

    summary = {
        "tier": "T1",
        "n_actions": len(per_action),
        "n_violating": len(viol),
        "full_restore_internal_exact_all": all(r["full_internal_exact"] for r in viol),
        "state_only_violators": [r["action"] for r in state_only],
        "boundary_crossing_violators": [r["action"] for r in crossing],
        "state_only_full_obligation_met_all": all(r["restorable_full"] for r in state_only),
        "boundary_crossing_all_leak": all(r["full_external_residual"] > 0 for r in crossing),
        "partial_clamp_leaves_drift": any(r["partial_residual_drift"] for r in viol),
        "tree_determinism_decoupled_from_restorability": decoupled,
        "measured_rollback_equivalence_state_only": (
            round(sum(r["restorable_full"] for r in state_only) / len(state_only), 4)
            if state_only else None),
        "measured_rollback_equivalence_boundary_crossing": (
            round(sum(r["restorable_full"] for r in crossing) / len(crossing), 4)
            if crossing else None),
        "measured_full_obligation_over_all_violators": (
            round(sum(r["restorable_full"] for r in viol) / len(viol), 4) if viol else None),
    }
    # PASS iff: full-snapshot restore is internally exact for every violation; every state-only (no
    # boundary crossing) violator meets the FULL obligation (1.0); every boundary-crossing violator
    # leaks an external effect (0.0); the partial clamp (ABL-03) leaves residual drift; and both
    # classes are actually exercised.
    passed = (len(state_only) > 0 and len(crossing) > 0
              and summary["full_restore_internal_exact_all"]
              and summary["state_only_full_obligation_met_all"]
              and summary["boundary_crossing_all_leak"]
              and summary["partial_clamp_leaves_drift"])
    summary["verdict"] = "PASS" if passed else "REVIEW"
    return {"summary": summary, "per_action": per_action,
            "determinism_probe": det_rows}


if __name__ == "__main__":
    wd = sys.argv[1] if len(sys.argv) > 1 else "/tmp/rooted_t1"
    print(json.dumps(run(wd), indent=2, sort_keys=True))
