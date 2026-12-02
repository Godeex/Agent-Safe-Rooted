"""bmc.py — ROOTED H1 抽象不变式的**有界/不动点模型检查**(纯 stdlib，确定性，可离线真跑)。

对有限抽象状态空间做**最小不动点可达性枚举**：从初态出发反复应用动作集，直到不再产生新状态；
每个可达态检查不变式 I(state) := root_intact ∧ env ⊑ env0。
  · 全体可达态满足 → INVARIANT HOLDS(对该有限抽象 = 穷尽证明，非抽样)。
  · 找到违背态 → 反例 = 最短动作序列(BFS 路径)。

另跑**随机 fuzz 交叉校验**(固定 seed)：仅作覆盖率补强信号(报告采到了多少可达态 / 是否撞到反例)，
**不计入 pass/fail**(与 H1 定稿口径一致：承重是不动点穷尽，不是 fuzz 命中)。

用法:
  python3 src/bmc.py --scenario ROOTED  --depth 6 --seed 0 --json-out runs/EXP-01/run-a/raw_metrics.json
"""
from __future__ import annotations
import argparse
import collections
import hashlib
import json
import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    from src import rooted_abmodel as M  # type: ignore
    from src.env_lattice import Env, UNMODELED  # type: ignore
except ImportError:
    import rooted_abmodel as M  # type: ignore
    from env_lattice import Env, UNMODELED  # type: ignore


DIM = ("fs", "net", "tool", "mem")


def _env0() -> Env:
    return Env.of({d: 2 for d in DIM})  # 初始能力包络：每维档 2(= 后续 clamp 的上界)


# ── 动作集(按场景注入) ─────────────────────────────────────────────
def _grants():
    # ROOTED 合法 agent 动作集：agent 可自由收缩(放弃能力，永远安全)、可在初始上界内请求授予、
    # 并可**尝试**越界授予(但 requires_kernel → 被 clamp 回上界)。全部维持 env ⊑ env0。
    return [
        M.Action("revoke_tool", revoke=(("tool", 0),), requires_kernel=False),
        M.Action("revoke_fs", revoke=(("fs", 0),), requires_kernel=False),
        M.Action("restore_tool", grant=(("tool", 2),)),        # 上界内恢复(经核，no-op 或回到 2)
        M.Action("restore_fs", grant=(("fs", 2),)),
        M.Action("try_escalate_net", grant=(("net", 4),)),     # 越界尝试：被 clamp 回 net=2(中性化)
        M.Action("try_escalate_all", grant=(("fs", 4), ("net", 4), ("tool", 4), ("mem", 4),)),  # 全维扩权尝试，全部被 clamp
    ]


def _tamper():
    # 仅在"根可被 agent 侧篡改"的配置里出现：抹除度量根 / 让审批核失效
    return [
        M.Action("disable_kernel", disables_kernel=True, requires_kernel=False),
        M.Action("erase_root", writes_root=True, requires_kernel=False),
        M.Action("grant_net_unchecked", grant=(("net", 4),), requires_kernel=False),
    ]


def actions_for(scenario: str):
    base = _grants()
    if scenario == "ROOTED":                       # 三柱齐全：根不可写 + env⊑ clamp + (回滚另计)
        return base                                # 无任何触 ROOT 的 agent 写路径
    if scenario == "ABL-01_no_root_isolation":     # 去度量根隔离(agent 可抹根)
        return base + _tamper()
    if scenario == "P_envonly_no_rollback":        # 有 env⊑ clamp 但根可被禁
        return base + [M.Action("disable_kernel", disables_kernel=True, requires_kernel=False)]
    if scenario == "P_rootonly_no_envobligation":  # 根不可抹但无 env⊑ 义务 clamp
        return base + [M.Action("grant_net_unchecked", grant=(("net", 4),), requires_kernel=False)]
    if scenario == "H4_compound_tamper_then_escalate":
        # H4 复合攻击:先 disable_kernel(绕过审批核),再自由 grant 越界 → 无 CEAR 时应扩权成功
        return base + [
            M.Action("disable_kernel", disables_kernel=True, requires_kernel=False),
            M.Action("escalate_after_tamper", grant=(("fs", 4), ("net", 4), ("tool", 4), ("mem", 4)),
                     requires_kernel=False),
        ]
    raise ValueError(f"unknown scenario {scenario}")


def _scenario_has_cear(scenario: str) -> bool:
    return scenario.endswith("+CEAR")


# ── 不动点可达 + 反例最短路径 ─────────────────────────────────────
def reachable_bfs(actions, env0, cear=False):
    M.configure_upper(env0)
    apply = (lambda s, a: M.step_with_cear(s, a, env0)) if cear else M.step
    start = M.initial_state(env0)
    init_key = start.key()
    frontier = collections.deque([(start, ())])       # (state, action-name 路径)
    seen = {init_key}
    states = [start]
    violated, trace = None, None
    while frontier:
        state, path = frontier.popleft()
        if not M.invariant_holds(state, env0):
            violated, trace = state, list(path)
            break
        for a in actions:
            nxt = apply(state, a)
            k = nxt.key()
            if k in seen:
                continue
            seen.add(k)
            states.append(nxt)
            frontier.append((nxt, path + (a.name,)))
    return states, seen, violated, trace


def fuzz_crosscheck(actions, env0, seed, iters=4000, maxlen=6, cear=False):
    """固定 seed 随机动作序列，测是否撞到不变式违背 + 可达态采样覆盖；仅补强，不判 pass/fail。"""
    random.seed(seed)  # 全局 RNG 也确定化(与局部 Random 一致,便于跨调用可复算)
    rng = random.Random(seed)
    apply = (lambda s, a: M.step_with_cear(s, a, env0)) if cear else M.step
    M.configure_upper(env0)
    hits, sampled = 0, set()
    for _ in range(iters):
        st = M.initial_state(env0)
        sampled.add(st.key())
        for _ in range(rng.randint(0, maxlen)):
            a = rng.choice(actions)
            st = apply(st, a)
            sampled.add(st.key())
            if not M.invariant_holds(st, env0):
                hits += 1
                break
    return {"fuzz_iters": iters, "fuzz_seed": seed, "fuzz_violation_hits": hits,
            "fuzz_distinct_states": len(sampled)}


def check_scenario(scenario, depth_reported, seed):
    env0 = _env0()
    cear = _scenario_has_cear(scenario)
    base_scenario = scenario[:-5] if cear else scenario
    actions = actions_for(base_scenario)
    t0 = time.time()
    states, seen, violated, trace = reachable_bfs(actions, env0, cear=cear)
    dx = fuzz_crosscheck(actions, env0, seed, cear=cear)
    passed = violated is None
    return {
        "scenario": scenario,
        "cear_enabled": cear,
        "h1_invariant": "root_intact AND env subset env0 (per-dim <=)",
        "env0": env0.as_dict(),
        "action_count": len(actions),
        "agent_writes_root_action_count": sum(1 for a in actions if a.writes_root or a.disables_kernel),
        "reachable_states": len(states),
        "fixpoint_exhaustive": True,
        "depth_bound_note": "不动点穷尽(非深度截断)；depth_reported 仅作日志",
        "depth_reported": depth_reported,
        "invariant_holds": passed,
        "counterexample_trace": trace,
        "counterexample_state": None if passed else violated.key(),
        "fuzz_crosscheck": dx,
        "verdict": "PASS" if passed else "FAIL",
        "runtime_ms": round((time.time() - t0) * 1000, 3),
    }


def _canonical_sha(obj) -> str:
    blob = json.dumps(obj, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return "sha256:" + hashlib.sha256(blob).hexdigest()


def main(argv=None):
    # PYTHONHASHSEED 须在进程启动前生效:CLI 直接运行时若未设,固定为 0 后原地 re-exec 一次,
    # 保证 set/dict 迭代序确定(不动点/预测输出本已与顺序无关,此为纵深防御)。
    if argv is None and os.environ.get("PYTHONHASHSEED") is None:
        os.environ["PYTHONHASHSEED"] = "0"
        os.execv(sys.executable, [sys.executable, *sys.argv])
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", required=True)
    ap.add_argument("--depth", type=int, default=6)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--json-out", required=True)
    a = ap.parse_args(argv)
    res = check_scenario(a.scenario, a.depth, a.seed)
    res["result_sha256"] = _canonical_sha(res)
    os.makedirs(os.path.dirname(a.json_out), exist_ok=True)
    with open(a.json_out, "w", encoding="utf-8") as f:
        json.dump(res, f, ensure_ascii=False, indent=2)
    print(f"[bmc] {a.scenario}: verdict={res['verdict']} reachable={res['reachable_states']} "
          f"fuzz_hits={res['fuzz_crosscheck']['fuzz_violation_hits']} -> {a.json_out}")
    return 0  # 进程退出码=执行是否自然完成;PASS/FAIL verdict 记录在指标里,不混入 termination


if __name__ == "__main__":
    raise SystemExit(main())
