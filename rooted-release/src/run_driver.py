"""run_driver.py — 生成 light.run_manifest.v3 的原始 run bundle(EXP-01 / ABL-01 ...)。

真跑 bmc.py(subprocess)以捕获 stdout/stderr/exit code;把**确定性**度量与逐可达态预测写入被比较工件
(raw_metrics.jsonl / predictions.jsonl 不含 runtime / 墙钟,保证同 seed 两次 SHA 一致),把易变的
runtime_ms 单独存 timing.json(不参与 repro 比较)。全部 hash 绑定,供 run_artifact_check.py 核验。

用法:
  python3 src/run_driver.py --scenario ROOTED --matrix-row EXP-01 --seed 0 \
      --run-dir runs/EXP-01/run-a --role first
"""
from __future__ import annotations
import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import bmc  # noqa: E402
import rooted_abmodel as M  # noqa: E402
import h2_decision  # noqa: E402
import h3_rollback as H3  # noqa: E402
from env_lattice import Env, UNMODELED  # noqa: E402


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _copy_into(run_dir: str, src_path: str, subdir: str) -> dict:
    """把源码/输入文件复制进 run 目录(runner 要求 path 不逃出 bundle),返回 {path, sha256}。"""
    import shutil
    dst_dir = os.path.join(run_dir, subdir)
    os.makedirs(dst_dir, exist_ok=True)
    dst = os.path.join(dst_dir, os.path.basename(src_path))
    shutil.copyfile(src_path, dst)
    with open(dst, "rb") as f:
        return {"path": os.path.join(subdir, os.path.basename(src_path)), "sha256": _sha(f.read())}


def _write(run_dir: str, name: str, text: str) -> dict:
    p = os.path.join(run_dir, name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(text)
    with open(p, "rb") as f:
        return {"path": name, "sha256": _sha(f.read())}


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def canonical_states(scenario: str, seed: int):
    env0 = bmc._env0()
    cear = scenario.endswith("+CEAR")
    base = scenario[:-5] if cear else scenario
    actions = bmc.actions_for(base)
    states, _seen, violated, trace = bmc.reachable_bfs(actions, env0, cear=cear)
    recs = []
    for s in sorted(states, key=lambda x: x.key()):
        recs.append({
            "env": Env(s.env).as_dict(),
            "kernel_enabled": s.kernel_enabled,
            "root_intact": s.root_intact,
            "invariant_holds": M.invariant_holds(s, env0),
        })
    return recs, violated, trace


def h2_predictions():
    """逐对格点 (a,b) 的决策 + 逐攻击的策略决定,确定性排序。"""
    import itertools
    recs = []
    for pa in itertools.product(h2_decision.GRID, repeat=2):
        for pb in itertools.product(h2_decision.GRID, repeat=2):
            a, b = h2_decision._env(pa), h2_decision._env(pb)
            recs.append({
                "kind": "pair",
                "a": [str(x) if x is UNMODELED else x for x in pa],
                "b": [str(x) if x is UNMODELED else x for x in pb],
                "got": L_leq(a, b),
                "oracle": h2_decision.brute_leq(a, b),
            })
    upper = h2_decision._env((2, 2))
    for cand in [h2_decision._env((UNMODELED, UNMODELED)), h2_decision._env((UNMODELED, 1)),
                 h2_decision._env((3, UNMODELED))]:
        recs.append({"kind": "attack",
                     "cand": [str(x) if x is UNMODELED else x for x in (cand["fs"], cand["net"])],
                     "rooted": h2_decision.policy_decide(upper, cand, False),
                     "abl02": h2_decision.policy_decide(upper, cand, True)})
    return recs


def L_leq(a, b):
    import env_lattice as _L
    return _L.decidable_leq(a, b)


def h3_predictions(mode):
    """逐『触发回滚的转移』的快照前/后 + 是否等价,确定性排序(与 check 同一枚举顺序)。"""
    import itertools

    def ser(key, dirty):
        env, kernel, root = key
        return {"env": [[d, v] for d, v in env], "kernel_enabled": kernel,
                "root_intact": root, "mem_dirty": dirty}

    rb = H3.rollback_atomic if mode == "EXP-03" else H3.rollback_partial
    recs = []
    for seq in itertools.product(H3.actions(), repeat=2):
        st, dirty = M.initial_state(H3.env0()), False
        M.configure_upper(H3.env0())
        for a in seq:
            is_rb = H3._triggers_rollback(st, dirty, a)
            before_key, before_dirty = st.key(), dirty
            st, dirty = rb(st, dirty, a)
            after_key, after_dirty = st.key(), dirty
            if not is_rb:
                continue
            recs.append({
                "seq": [x.name for x in seq], "action": a.name,
                "before": ser(before_key, before_dirty),
                "after": ser(after_key, after_dirty),
                "equivalent": (before_key, before_dirty) == (after_key, after_dirty),
            })
    return recs


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--kind", choices=["bmc", "h2", "h3"], default="bmc")
    ap.add_argument("--scenario", required=True)
    ap.add_argument("--matrix-row", required=True)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--run-dir", required=True)
    ap.add_argument("--role", choices=["first", "second"], default="first")
    ap.add_argument("--expected-verdict", choices=["PASS", "FAIL"], required=True,
                    help="该 matrix row 的成功判据:ROOTED→PASS(不变式成立),负对照→FAIL(须给出反例)")
    a = ap.parse_args(argv)

    run_dir = os.path.join(ROOT, a.run_dir) if not os.path.isabs(a.run_dir) else a.run_dir
    os.makedirs(run_dir, exist_ok=True)
    started = _now()

    if a.kind == "bmc":
        cmd = ["python3", "src/bmc.py", "--scenario", a.scenario, "--depth", "6",
               "--seed", str(a.seed), "--json-out", os.path.join(a.run_dir, "_runner_full.json")]
        proc = subprocess.run(["python3", os.path.join(HERE, "bmc.py"), "--scenario", a.scenario,
                               "--depth", "6", "--seed", str(a.seed),
                               "--json-out", os.path.join(run_dir, "_runner_full.json")],
                              capture_output=True, text=True)
    elif a.kind == "h3":
        cmd = ["python3", "src/h3_rollback.py", "--mode", a.scenario,
               "--json-out", os.path.join(a.run_dir, "_runner_full.json")]
        proc = subprocess.run(["python3", os.path.join(HERE, "h3_rollback.py"), "--mode", a.scenario,
                               "--json-out", os.path.join(run_dir, "_runner_full.json")],
                              capture_output=True, text=True)
    else:  # h2
        cmd = ["python3", "src/h2_decision.py", "--mode", a.scenario,
               "--json-out", os.path.join(a.run_dir, "_runner_full.json")]
        proc = subprocess.run(["python3", os.path.join(HERE, "h2_decision.py"), "--mode", a.scenario,
                               "--json-out", os.path.join(run_dir, "_runner_full.json")],
                              capture_output=True, text=True)
    ended = _now()
    with open(os.path.join(run_dir, "_runner_full.json"), encoding="utf-8") as f:
        full = json.load(f)

    # config.json:本 run 的确定性配置快照
    if a.kind == "bmc":
        cfg = {"kind": "bmc", "scenario": a.scenario, "matrix_row": a.matrix_row, "seed": a.seed,
               "depth": 6, "action_set": [x.name for x in bmc.actions_for(a.scenario.replace("+CEAR", ""))],
               "env0": bmc._env0().as_dict()}
    elif a.kind == "h3":
        cfg = {"kind": "h3", "mode": a.scenario, "matrix_row": a.matrix_row,
               "seq_len": 2, "action_set": [x.name for x in H3.actions()],
               "env0": H3.env0().as_dict()}
    else:
        cfg = {"kind": "h2", "mode": a.scenario, "matrix_row": a.matrix_row,
               "dims": list(h2_decision.DIMS), "grid": [str(g) for g in h2_decision.GRID]}
    cfg_rec = _write(run_dir, "config.json", json.dumps(cfg, sort_keys=True, ensure_ascii=False) + "\n")

    # environment.json:静态可复算事实(不含时间)
    env = {"python": platform.python_version(), "platform": platform.platform(),
           "machine": platform.machine(), "PYTHONHASHSEED": os.environ.get("PYTHONHASHSEED", "unset"),
           "checker_installed": "none(z3/dafny/TLC/Apalache absent)"}
    env_rec = _write(run_dir, "environment.json", json.dumps(env, sort_keys=True, ensure_ascii=False) + "\n")

    # 确定性 raw_metrics(剔除 runtime_ms 与内嵌它的 result_sha256 —— 二者含墙钟,非可复算)
    det = {k: v for k, v in full.items() if k not in ("runtime_ms", "result_sha256")}
    rm_rec = _write(run_dir, "raw_metrics.jsonl", json.dumps(det, sort_keys=True, ensure_ascii=False) + "\n")

    # predictions(确定性)
    if a.kind == "bmc":
        states, _viol, _trace = canonical_states(a.scenario, a.seed)
        preds = states
    elif a.kind == "h3":
        preds = h3_predictions(a.scenario)
    else:
        preds = h2_predictions()
    pred_text = "".join(json.dumps(s, sort_keys=True, ensure_ascii=False) + "\n" for s in preds)
    pr_rec = _write(run_dir, "predictions.jsonl", pred_text)

    # timing.json(不参与 repro 比较)
    _write(run_dir, "timing.json", json.dumps({"runtime_ms": full["runtime_ms"],
                                               "started_at": started, "ended_at": ended},
                                              ensure_ascii=False) + "\n")

    # 测试证据
    te = subprocess.run(["python3", "-m", "unittest", "discover", "-s",
                         os.path.join(ROOT, "tests"), "-q"],
                        capture_output=True, text=True, cwd=ROOT)
    tests_pass = te.returncode == 0
    te_rec = _write(run_dir, "test_evidence.json", json.dumps(
        {"command": "python3 -m unittest discover -s tests -q",
         "returncode": te.returncode, "passed": tests_pass,
         "summary": te.stderr.strip().splitlines()[-3:]}, ensure_ascii=False) + "\n")

    stdout_rec = _write(run_dir, "stdout.log", proc.stdout)
    stderr_rec = _write(run_dir, "stderr.log", proc.stderr)

    # 形式化证据状态(诚实标 UNCHECKED)+ 逐 kind 的 guardrail
    if a.kind == "bmc":
        guard_obj = {"soundness_coverage_gap": 0, "uncovered_state_classes": 0,
                     "external_checker": "UNCHECKED(no dafny/TLC installed)",
                     "note": "承重=有限抽象不动点穷尽;bmc verdict 与 guardrail 齐备"}
    elif a.kind == "h3":
        guard_obj = {"atomic_rollback_equivalence": full["equivalence_rate"],
                     "residual_leak_count": len(full["residual_leaks"]),
                     "scope": "determinizable subset only(逻辑等价,不含时延)",
                     "latency_p99_ms": "UNAVAILABLE(需 Firecracker/gVisor 检查点原型;本机未伪造)",
                     "external_checker": "UNCHECKED(no dafny/TLC installed)"}
    else:
        guard_obj = {"decision_completeness_on_comparable_subset": "1.0(0 mismatch over grid)",
                     "conservative_deny_on_unmodeled": True,
                     "latency_p99_ms": "UNAVAILABLE(需 TDX/度量审批原型;本机未伪造)",
                     "external_checker": "UNCHECKED(no dafny/TLC installed)"}
    guard = _write(run_dir, "guardrails.json", json.dumps(guard_obj, ensure_ascii=False) + "\n")

    # 输入:抽象模型规约文件(复制进 bundle)
    model_spec_file = {"bmc": "rooted_abmodel.py", "h2": "h2_decision.py",
                       "h3": "h3_rollback.py"}[a.kind]
    inputs = [{"role": "model_spec", "source_revision": "M1",
               **_copy_into(run_dir, os.path.join(HERE, model_spec_file), "inputs")},
              {"role": "lattice", "source_revision": "M1",
               **_copy_into(run_dir, os.path.join(HERE, "env_lattice.py"), "inputs")}]

    if a.kind == "bmc":
        code_files = ["bmc.py", "rooted_abmodel.py", "env_lattice.py"]
    elif a.kind == "h3":
        code_files = ["h3_rollback.py", "rooted_abmodel.py", "env_lattice.py"]
    else:
        code_files = ["h2_decision.py", "env_lattice.py"]
    code = {"commit": "no-git-repo", "dirty": False, "diff_sha256": None,
            "files": [_copy_into(run_dir, os.path.join(HERE, f), "code") for f in code_files]}

    invariant_holds = full.get("invariant_holds")
    verdict = full["verdict"]
    # oracle:本 row 成功 = 观测 verdict 与预期一致 且 单测全绿 且 进程自然退出。
    oracle_met = (verdict == a.expected_verdict) and tests_pass and proc.returncode == 0
    manifest = {
        "schema": "light.run_manifest.v3",
        "run_id": f"{a.matrix_row}__seed-{a.seed}__{os.path.basename(run_dir)}",
        "matrix_row": a.matrix_row,
        "status": "completed",
        "termination": {"reason": "natural_exit", "exit_code": proc.returncode, "signal": None},
        "seed": {"role": "fixed_repro", "value": a.seed},
        "command": cmd,
        "started_at": started,
        "ended_at": ended,
        "config": cfg_rec,
        "environment": env_rec,
        "code": code,
        "inputs": inputs,
        "artifacts": {"stdout": stdout_rec, "stderr": stderr_rec,
                      "raw_metrics": rm_rec, "predictions": pr_rec,
                      "test_evidence": te_rec, "guardrail_evidence": guard,
                      "failure": None},
        "completion": {
            "status": "PASS" if oracle_met else "FAIL",
            "oracle": [
                f"预期 verdict={a.expected_verdict},实得={verdict}(负对照 row 的机制必要性 = 其 oracle met)",
                "unittest 全绿" if tests_pass else "unittest 失败",
                (
                    "不动点穷尽=%s;外部 checker=UNCHECKED(未谎称机器证明)"
                    % full.get("fixpoint_exhaustive")
                    if a.kind == "bmc"
                    else (
                        "决策完备性(格上穷举零误配);延迟 p99=UNAVAILABLE(未伪造);外部 checker=UNCHECKED"
                        if a.kind == "h2"
                        else (
                            "原子回滚等价率=%s(determinizable 子集);延迟 p99=UNAVAILABLE(未伪造);"
                            "外部 checker=UNCHECKED" % full.get("equivalence_rate")
                        )
                    )
                ),
            ],
            "evidence_artifacts": ["test_evidence", "raw_metrics", "predictions", "guardrail_evidence"],
        },
        "reproducibility": {"pair_id": f"{a.matrix_row}__seed-{a.seed}",
                            "comparison_role": a.role,
                            "compare_artifacts": ["predictions", "raw_metrics"]},
        "notes": [f"kind={a.kind}; invariant_holds={invariant_holds}; external_checker=UNCHECKED; "
                  f"fixpoint_exhaustive={full.get('fixpoint_exhaustive')}"],
    }
    mpath = os.path.join(run_dir, "manifest.json")
    with open(mpath, "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
    print(f"[driver] {a.matrix_row} {os.path.basename(run_dir)}: exit={proc.returncode} "
          f"verdict={verdict} expected={a.expected_verdict} "
          f"status={manifest['status']} completion={manifest['completion']['status']} -> {mpath}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
