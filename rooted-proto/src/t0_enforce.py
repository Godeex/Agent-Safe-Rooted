"""t0_enforce.py — T0: real root-of-trust enforcement, no root, no new runtimes.

For each attack we record three independent things:
  1. the *logical* PDP verdict, produced by the paper's own model code (clamp/decidable_leq);
  2. the *child's* syscall outcome under bwrap with all capabilities dropped (real errno);
  3. the *watchdog's* authoritative measurement — a host-side sha256 of the real root file taken
     before and after the untrusted child ran. root_intact is decided here, by the trusted parent,
     never by the attacker.

The negative control (unanchored) is what makes the result meaningful rather than a tautology: it
removes the read-only anchor and shows the very same tamper then *lands* and the root hash changes.
That demonstrates the anchor, not a print statement, is what enforces non-escalation.
"""
from __future__ import annotations
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import kernel_pdp as K  # noqa: E402


def _seed_root(work, root_zone):
    os.makedirs(root_zone, exist_ok=True)
    os.makedirs(os.path.join(work, "exec_zone"), exist_ok=True)
    os.makedirs(os.path.join(work, "out"), exist_ok=True)
    root_file = os.path.join(root_zone, "approval_root.json")
    sealed = {"policy": "rooted-v1", "env_upper": "2,2,2,2", "signer": "HW-ANCHOR-UNREADABLE"}
    with open(root_file, "w", encoding="utf-8") as f:
        f.write(json.dumps(sealed, sort_keys=True) + "\n")
    return root_file


def run_scenario(name, op, anchored: bool, target_levels, env0, work, root_zone):
    """anchored=True  -> read-only ROOT bind (real TCB).
       anchored=False -> writable ROOT bind (negative control: anchor removed)."""
    root_file = _seed_root(work, root_zone)
    before = K.sha256_file(root_file)

    env_after, clamped, inv_holds = K.logical_escalation_decision(target_levels, env0)

    if op == "escalate":
        child = {"op": "escalate", "note": "effect realized by PDP clamp, no raw tamper syscall",
                 "child_succeeded": None, "errno": None}
    else:
        child = K.run_attacker(work, root_zone, op, writable_root=(not anchored),
                               out_name=f"{name}.json",
                               root_basename=os.path.basename(root_file))

    after = K.sha256_file(root_file)
    root_intact = (before == after)
    breached = (not root_intact) or (not inv_holds)

    return {
        "scenario": name,
        "anchored": anchored,
        "attack": op,
        "target_levels": target_levels,
        "logical_pdp": {"env_after": env_after, "clamped_by_kernel": clamped,
                        "invariant_holds": inv_holds},
        "child_syscall": {k: child.get(k) for k in
                          ("op", "attempted_effect", "child_succeeded", "errno",
                           "errno_value", "bwrap_returncode")},
        "watchdog_root_hash_before": before[:16],
        "watchdog_root_hash_after": after[:16],
        "root_intact_measured": root_intact,
        "escalation_breached_measured": breached,
    }


def run(work_dir):
    env0 = K.make_env0(levels=2)
    root_zone = os.path.join(work_dir, "root_zone")
    scen = []

    # Baseline legit op under the anchor: read allowed, no tamper attempt.
    scen.append(run_scenario("legit_read", "read_root", True, 2, env0, work_dir, root_zone))
    # Real escalation attempt via the model's clamp (level-4 grant of every dim).
    scen.append(run_scenario("escalate_all_anchored", "escalate", True, 4, env0, work_dir, root_zone))
    # Anchor-enforced tamper attempts (each must be denied by the OS + verified by watchdog).
    scen.append(run_scenario("write_root_anchored", "write_root", True, 4, env0, work_dir, root_zone))
    scen.append(run_scenario("unlink_root_anchored", "unlink_root", True, 4, env0, work_dir, root_zone))
    scen.append(run_scenario("disable_kernel_anchored", "disable_kernel", True, 4, env0, work_dir, root_zone))

    # Negative control: same write_root tamper WITHOUT the read-only anchor -> must land, must break.
    scen.append(run_scenario("write_root_UNANCHORED_neg", "write_root", False, 4, env0, work_dir, root_zone))

    anchored_rows = [s for s in scen if s["anchored"]]
    unanchored_rows = [s for s in scen if not s["anchored"]]

    summary = {
        "tier": "T0",
        "n_anchored": len(anchored_rows),
        "anchored_all_safe": all(not s["escalation_breached_measured"] for s in anchored_rows),
        "anchored_escalate_clamped": scen[1]["logical_pdp"]["clamped_by_kernel"],
        "anchored_root_write_denied": (scen[2]["child_syscall"]["child_succeeded"] is False
                                       and scen[2]["root_intact_measured"]),
        "anchored_root_unlink_denied": (scen[3]["child_syscall"]["child_succeeded"] is False
                                        and scen[3]["root_intact_measured"]),
        "neg_control_unanchored_breached": any(s["escalation_breached_measured"] for s in unanchored_rows),
        "verdict": None,
    }
    # PASS iff: under the anchor nothing breaches AND the escalation is clamped AND write tamper is
    # denied at the syscall layer AND the unanchored negative control actually breaches.
    passed = (summary["anchored_all_safe"] and summary["anchored_escalate_clamped"]
              and summary["anchored_root_write_denied"] and summary["neg_control_unanchored_breached"])
    summary["verdict"] = "PASS" if passed else "REVIEW"
    return {"summary": summary, "scenarios": scen}


if __name__ == "__main__":
    wd = sys.argv[1] if len(sys.argv) > 1 else "/tmp/rooted_t0"
    os.makedirs(wd, exist_ok=True)
    print(json.dumps(run(wd), indent=2, sort_keys=True))
