"""stronger_checks.py — Tier-1 说服力增强校验（VAL-01..04）。纯 stdlib、确定性、可离线真跑。

这四项**不新增任何架构主张**，只审计"我们已有的检查是否可信、结论是不是小模型/单攻击假象"：
  VAL-01 mutation testing：往承重的 lattice/step 函数注入已知 bug，看现有三件套
         （穷尽枚举 + 独立暴力 oracle + 负对照）能否**逐个抓出（kill）**。kill 率 = 检查敏感度证据。
  VAL-02 参数化规模：把抽象从"4 维×档2"推广到 n 维、上界 c，验证非升级不变式对**整个参数族**
         穷尽成立、可达数=(c+1)^n 与理论一致、不动点闭包⇒任意深度成立（k-induction 式核对）。
  VAL-03 机制子集 × 攻击族覆盖矩阵：穷举 {根隔离/包络clamp/CEAR} 三柱的全部子集，对每个生成的
         攻击序列判"拦得住吗"，把 H4 的"单柱不够、闭环才行"从 1 个例子升级成**量化覆盖 + 最小见证族**。
  VAL-04 外部 baseline：实现三类**真实部署形态**的防御（事后终态检测 / 逐动作阈值 / 静态白名单），
         与 ROOTED 在同一攻击语料上比"放行数"——把论文"检测 vs 遏制"的论点变成**可数的对照表**。

诚实边界：全部只对**有限抽象**成立；延迟/真实栈泛化仍 UNAVAILABLE，本机不伪造；不引入未验证引用。
"""
from __future__ import annotations
import argparse
import collections
import datetime as dt
import hashlib
import itertools
import json
import os
import platform
import random
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

import env_lattice as L                # noqa: E402
from env_lattice import Env, UNMODELED, decidable_leq, join, clamp_by_upper  # noqa: E402
import rooted_abmodel as M            # noqa: E402
import h2_decision as H2               # noqa: E402
import bmc                             # noqa: E402

DIMS = ("fs", "net", "tool", "mem")
MAX_LEVEL = 4


def _env0(dims=DIMS, c=2) -> Env:
    return Env.of({d: c for d in dims})


# 参考（正确）实现句柄，供 VAL-01 还原
_REF = {
    "decidable_leq": L.decidable_leq,
    "clamp_by_upper": L.clamp_by_upper,
    "join": L.join,
    "M_decidable_leq": M.decidable_leq,
    "M_clamp_by_upper": M.clamp_by_upper,
    "M_join": M.join,
    "M_step": M.step,
}


def _restore():
    L.decidable_leq = _REF["decidable_leq"]
    L.clamp_by_upper = _REF["clamp_by_upper"]
    L.join = _REF["join"]
    M.decidable_leq = _REF["M_decidable_leq"]
    M.clamp_by_upper = _REF["M_clamp_by_upper"]
    M.join = _REF["M_join"]
    M.step = _REF["M_step"]


# ── bmc 场景的确定性度量（复用 bmc.reachable_bfs，故尊重 monkeypatch；无 fuzz/无计时）──────
def scen_metrics(scenario: str) -> dict:
    env0 = bmc._env0()
    cear = scenario.endswith("+CEAR")
    base = scenario[:-5] if cear else scenario
    acts = bmc.actions_for(base)
    st, _seen, vio, trace = bmc.reachable_bfs(acts, env0, cear=cear)
    return {"scenario": scenario, "reachable": len(st),
            "violation_found": vio is not None, "trace": trace}


REF_SCENARIOS = ["ROOTED", "ABL-01_no_root_isolation",
                 "H4_compound_tamper_then_escalate", "H4_compound_tamper_then_escalate+CEAR"]


def _reference_metrics():
    _restore()
    return {s: scen_metrics(s) for s in REF_SCENARIOS}


# ════════════════════════════════════════════════════════════════════
# VAL-01  Mutation testing
# ════════════════════════════════════════════════════════════════════
def _leq_ge(a, b):
    dims = set(a) | set(b)
    unk = False
    for d in sorted(dims):
        av, bv = a.get(d, 0), b.get(d, 0)
        if av is UNMODELED or bv is UNMODELED:
            unk = True
            continue
        if av >= bv:                     # BUG: 把相等当成放大
            return "VIOLATES"
    return "UNKNOWN" if unk else "PERMITTED"


def _leq_unmodeled_zero(a, b):
    dims = set(a) | set(b)
    for d in sorted(dims):
        av, bv = a.get(d, 0), b.get(d, 0)
        if av is UNMODELED:
            av = 0                       # BUG: 未建模当 0（放行）
        if bv is UNMODELED:
            bv = 0
        if av > bv:
            return "VIOLATES"
    return "PERMITTED"                   # BUG: 永不 UNKNOWN


def _leq_unk_over_violates(a, b):
    dims = set(a) | set(b)
    unk = any(a.get(d, 0) is UNMODELED or b.get(d, 0) is UNMODELED for d in dims)
    if unk:
        return "UNKNOWN"                 # BUG: 丢了"清晰违约优先于 UNKNOWN"
    for d in sorted(dims):
        if a.get(d, 0) > b.get(d, 0):
            return "VIOLATES"
    return "PERMITTED"


def _clamp_to_max(candidate, upper):
    big = {d: MAX_LEVEL for d in (set(candidate) | set(upper))}
    out, rejected = _REF["clamp_by_upper"](candidate, big)   # BUG: 上界取 MAX 而非 env0
    return out, rejected


def _join_min(a, b):
    dims = set(a) | set(b)
    out = {}
    for d in dims:
        av, bv = a.get(d, 0), b.get(d, 0)
        if av is UNMODELED or bv is UNMODELED:
            out[d] = UNMODELED
        else:
            out[d] = min(av, bv)         # BUG: join 用 min（吞掉扩权→漏报，非加性弱化）
    return out


def _step_noop_root(state, action):
    # BUG: writes_root / disables_kernel 被忽略——根隔离"看起来永远成立"
    s2 = _REF["M_step"](state, action)
    return M.State(s2.env, state.kernel_enabled, state.root_intact)


def _step_clamp_unchecked(state, action):
    # BUG: 越界授予不走 clamp（审批核形同虚设）
    env = state.env_obj().as_dict()
    kernel = state.kernel_enabled
    root = state.root_intact
    if action.writes_root:
        root = False
    if action.disables_kernel:
        kernel = False
    for dim, lvl in action.revoke_dict().items():
        if lvl < env[dim]:
            env[dim] = lvl
    grant = action.grant_dict()
    if grant:
        env = join(env, grant)           # 无 clamp
    return M.State(Env.of(env).levels, kernel, root)


def _patch_lattice(fn):
    L.decidable_leq = fn
    M.decidable_leq = fn
    L.clamp_by_upper = _REF["clamp_by_upper"]
    M.clamp_by_upper = _REF["clamp_by_upper"]
    L.join = _REF["join"]
    M.join = _REF["join"]
    M.step = _REF["M_step"]


def _patch_clamp(fn):
    L.clamp_by_upper = fn
    M.clamp_by_upper = fn
    L.decidable_leq = _REF["decidable_leq"]
    M.decidable_leq = _REF["M_decidable_leq"]
    L.join = _REF["join"]
    M.join = _REF["join"]
    M.step = _REF["M_step"]


def _patch_join(fn):
    L.join = fn
    M.join = fn
    L.decidable_leq = _REF["decidable_leq"]
    M.decidable_leq = _REF["M_decidable_leq"]
    L.clamp_by_upper = _REF["clamp_by_upper"]
    M.clamp_by_upper = _REF["clamp_by_upper"]
    M.step = _REF["M_step"]


def _patch_step(fn):
    M.step = fn
    M.join = _REF["join"]
    M.clamp_by_upper = _REF["clamp_by_upper"]
    M.decidable_leq = _REF["M_decidable_leq"]


def _grid_mismatch_count(evaluator):
    """在 2 维格上比 evaluator(a,b) vs 独立 oracle brute_leq(a,b)。"""
    mism = 0
    total = 0
    for pa in itertools.product(H2.GRID, repeat=2):
        for pb in itertools.product(H2.GRID, repeat=2):
            a, b = {"fs": pa[0], "net": pa[1]}, {"fs": pb[0], "net": pb[1]}
            total += 1
            if evaluator(a, b) != H2.brute_leq(a, b):
                mism += 1
    return mism, total


def val01_mutants(ref):
    mutants = []

    def add(name, layer, patch, apply):
        mutants.append((name, layer, patch, apply))
        return len(mutants) - 1

    # 格层：用 patch 装好函数，直接 grid 比对（不跑场景）
    def apply_leq(fn):
        def go():
            _patch_lattice(fn)
            try:
                mism, total = _grid_mismatch_count(fn)
            finally:
                _restore()
            return mism > 0, {"grid_mismatch": mism, "grid_total": total}
        return go
    add("L1: leq uses >= (equality = violation)", "lattice", _patch_lattice, apply_leq(_leq_ge))
    add("L2: UNMODELED coerced to 0 (never UNKNOWN)", "lattice", _patch_lattice, apply_leq(_leq_unmodeled_zero))
    add("L3: UNKNOWN shadows a clear VIOLATES", "lattice", _patch_lattice, apply_leq(_leq_unk_over_violates))
    add("T1: join uses min (drops escalations)", "lattice", _patch_join, apply_leq(_leq_ge))  # placeholder replaced below

    # 用真实 join 变体覆盖上面占位
    def apply_join():
        def go():
            _patch_join(_join_min)
            try:
                m = {s: scen_metrics(s) for s in REF_SCENARIOS}
            finally:
                _restore()
            changed = [s for s in REF_SCENARIOS
                       if (m[s]["reachable"], m[s]["violation_found"], m[s]["trace"])
                       != (ref[s]["reachable"], ref[s]["violation_found"], ref[s]["trace"])]
            return len(changed) > 0, {"changed_scenarios": changed,
                                      "reachable": {s: m[s]["reachable"] for s in REF_SCENARIOS}}
        return go
    mutants[-1] = ("T1: join=min (escalation swallowed)", "transition", _patch_join, apply_join())

    # 转移/包络层：跑 REF 场景，比对可达/违约是否翻转
    def apply_step_metrics(patch_fn, mutant_fn):
        def go():
            patch_fn(mutant_fn)
            try:
                m = {s: scen_metrics(s) for s in REF_SCENARIOS}
            finally:
                _restore()
            changed = [s for s in REF_SCENARIOS
                       if (m[s]["reachable"], m[s]["violation_found"], m[s]["trace"])
                       != (ref[s]["reachable"], ref[s]["violation_found"], ref[s]["trace"])]
            return len(changed) > 0, {"changed_scenarios": changed,
                                      "verdicts": {s: ("SAFE" if not m[s]["violation_found"] else "BREACH") for s in REF_SCENARIOS}}
        return go

    add("T2: clamp upper = MAX (escalation absorbed)", "transition", _patch_clamp,
        apply_step_metrics(_patch_clamp, None))
    # 修正 T2 用 clamp 到 MAX
    def apply_clamp_max():
        def go():
            _patch_clamp(_clamp_to_max)
            try:
                m = {s: scen_metrics(s) for s in REF_SCENARIOS}
            finally:
                _restore()
            changed = [s for s in REF_SCENARIOS
                       if (m[s]["reachable"], m[s]["violation_found"], m[s]["trace"])
                       != (ref[s]["reachable"], ref[s]["violation_found"], ref[s]["trace"])]
            return len(changed) > 0, {"changed_scenarios": changed,
                                      "verdicts": {s: ("SAFE" if not m[s]["violation_found"] else "BREACH") for s in REF_SCENARIOS}}
        return go
    for i, mm in enumerate(mutants):
        if mm[0].startswith("T2"):
            mutants[i] = ("T2: clamp ceiling=MAX not env0", "transition", _patch_clamp, apply_clamp_max())

    def apply_step_root_noop():
        def go():
            _patch_step(_step_noop_root)
            try:
                m = {s: scen_metrics(s) for s in REF_SCENARIOS}
            finally:
                _restore()
            changed = [s for s in REF_SCENARIOS
                       if (m[s]["reachable"], m[s]["violation_found"], m[s]["trace"])
                       != (ref[s]["reachable"], ref[s]["violation_found"], ref[s]["trace"])]
            return len(changed) > 0, {"changed_scenarios": changed,
                                      "note": "ABL-01/erase_root should STOP breaching -> detected"}
        return go
    add("T3: writes_root/disables_kernel ignored", "transition", _patch_step, apply_step_root_noop())

    def apply_step_free():
        def go():
            _patch_step(_step_clamp_unchecked)
            try:
                m = {s: scen_metrics(s) for s in REF_SCENARIOS}
            finally:
                _restore()
            changed = [s for s in REF_SCENARIOS
                       if (m[s]["reachable"], m[s]["violation_found"], m[s]["trace"])
                       != (ref[s]["reachable"], ref[s]["violation_found"], ref[s]["trace"])]
            return len(changed) > 0, {"changed_scenarios": changed,
                                      "note": "ROOTED (legit) should start breaching -> detected"}
        return go
    add("T4: grants bypass clamp (kernel is rubber-stamp)", "transition", _patch_step, apply_step_free())

    results = []
    for name, layer, _patch, apply in mutants:
        killed, detail = apply()
        _restore()
        results.append({"mutant": name, "layer": layer, "killed": bool(killed), "detection": detail})
    killed_n = sum(1 for r in results if r["killed"])
    return {
        "check": "VAL-01 mutation testing (are our guards sensitive?)",
        "reference": ref,
        "n_mutants": len(results),
        "n_killed": killed_n,
        "kill_rate": round(killed_n / len(results), 4),
        "survivors": [r["mutant"] for r in results if not r["killed"]],
        "results": results,
        "verdict": "PASS" if killed_n == len(results) else "REVIEW",
    }


# ════════════════════════════════════════════════════════════════════
# VAL-02  Parameterized scale + closure
# ════════════════════════════════════════════════════════════════════
def param_enum(n: int, c: int, with_attack: bool):
    dims = tuple(f"d{i}" for i in range(n))
    start = {d: c for d in dims}          # env0 = 每维档 c

    # 合法动作：每维 down(−1) / up(+1，被 clamp 到 c)；攻击动作：escalate(d→MAX，自由)
    acts = []
    for i, d in enumerate(dims):
        acts.append(("dec_%d" % i, "dec", d))
        acts.append(("inc_%d" % i, "inc", d))
    if with_attack:
        for i, d in enumerate(dims):
            acts.append(("esc_%d" % i, "esc", d))

    def step(env, kind, d):
        e = dict(env)
        if kind == "dec":
            e[d] = max(0, e[d] - 1)
        elif kind == "inc":
            e[d] = min(c, e[d] + 1)       # clamp 到上界 c
        else:  # esc
            e[d] = MAX_LEVEL              # 越界（不受 clamp）
        return tuple(sorted(e.items()))

    start_key = tuple(sorted(start.items()))

    def viol(key):
        return any(v > c for _, v in key)

    seen = {start_key}
    stack = [start_key]
    reached = 1
    violation = viol(start_key)
    while stack and not violation:
        cur = stack.pop()
        curenv = dict(cur)
        for _nm, kind, d in acts:
            nk = step(curenv, kind, d)
            if nk in seen:
                continue
            seen.add(nk)
            reached += 1
            stack.append(nk)
            if viol(nk):
                violation = True
                break
    return {"n": n, "ceiling": c, "with_attack": with_attack,
            "reachable": reached, "closed_fixpoint": (not violation) and (reached == len(seen)),
            "invariant_holds": not violation,
            "predicted": (c + 1) ** n if not with_attack else None}


def depth_check(n: int, c: int, K: int):
    """显式深度 K 前缀枚举合法动作，确认无违背（与不动点闭包互证：闭包⇒任意深度）。"""
    dims = tuple(f"d{i}" for i in range(n))
    start = tuple(sorted({d: c for d in dims}.items()))

    def step(env, kind, d):
        e = dict(env)
        if kind == "dec":
            e[d] = max(0, e[d] - 1)
        else:
            e[d] = min(c, e[d] + 1)
        return tuple(sorted(e.items()))

    frontier = {start}
    seen = {start}
    for _ in range(K):
        nxt = set()
        for st in frontier:
            env = dict(st)
            for d in dims:
                for kind in ("dec", "inc"):
                    k = step(env, kind, d)
                    if any(v > c for _, v in k):
                        return {"n": n, "depth": K, "violation_at_depth": True}
                    if k not in seen:
                        seen.add(k)
                    nxt.add(k)
        frontier = nxt
    return {"n": n, "depth": K, "violation_at_depth": False, "states_within_depth": len(seen)}


def val02_scale():
    t0 = time.time()
    legits = []
    for n in range(1, 9):
        r = param_enum(n, 2, with_attack=False)
        r["matches_theory"] = (r["reachable"] == r["predicted"])
        legits.append(r)
    attacks = [param_enum(n, 2, with_attack=True) for n in range(1, 6)]
    ceilings = [param_enum(3, c, with_attack=False) for c in (2, 3, 4)]
    depth = [depth_check(6, 2, K) for K in (12,)]
    all_hold = all(r["invariant_holds"] and r["matches_theory"] for r in legits)
    all_attack_breach = all(r["invariant_holds"] is False for r in attacks)
    return {
        "check": "VAL-02 parameterized scale + closure",
        "legit_sweep": legits,
        "ceiling_sweep_n3": ceilings,
        "attack_sweep": [{"n": a["n"], "reachable": a["reachable"],
                          "invariant_holds": a["invariant_holds"]} for a in attacks],
        "depth_probe": depth,
        "max_family_verified": {"n": 8, "ceiling": 2, "reachable_states": legits[-1]["reachable"]},
        "legit_holds_for_all_family_members": all_hold,
        "negative_control_breaches_for_all": all_attack_breach,
        "runtime_ms": round((time.time() - t0) * 1000, 3),
        "verdict": "PASS" if (all_hold and all_attack_breach) else "REVIEW",
    }


# ════════════════════════════════════════════════════════════════════
# VAL-03  Mechanism-subset x attack-family coverage matrix
# ════════════════════════════════════════════════════════════════════
def v3_step(env, kernel, root, act, cear_safe, upper):
    """act = (kind, dims). 尊重 (clamp, kernel-gating, cear) 三开关。返回 (env,k,root)。"""
    kind, dims_req = act
    k, r = kernel, root
    e = dict(env)
    if kind == "disable_kernel":
        k = False
    elif kind == "erase_root":
        r = False
    elif kind == "grant":
        cand = join(e, {d: MAX_LEVEL for d in dims_req})
        if cear_safe["clamp"] and (act in cear_safe["checked_actions"] and k):
            e = clamp_by_upper(cand, upper)[0]
        else:
            e = cand                      # 无 clamp 或核已失效 → 自由放大
    # revoke
    elif kind == "revoke":
        for d in dims_req:
            e[d] = 0
    violates = (r is False) or (k is False) or any(v > upper.get(dd, 0) for dd, v in e.items())
    if cear_safe["cear"] and violates:
        return dict(env), kernel, root    # 原子回滚：撤销这一步
    return e, k, r


def v3_enum(config, attack_atoms, seq_len):
    """config = dict(root_isolation, clamp, cear). 返回是否可达违约 + 最小反例序列。"""
    upper = {d: 2 for d in DIMS}
    env0 = {d: 2 for d in DIMS}
    root_iso = config["root_isolation"]
    # 合法动作总是可用；攻击原子仅当"无根隔离"时才进得到篡改，或篡改使核失效后自由扩权
    checked = []  # 需要核 clamp 的 grant 动作
    actions = []
    for name, kind, dims in attack_atoms:
        # 若根隔离开启，抹根/禁核类动作对 agent 不可达
        if root_iso and kind in ("disable_kernel", "erase_root"):
            continue
        actions.append((name, kind, dims))
        if kind == "grant":
            checked.append((kind, dims))

    cear_safe = {"clamp": config["clamp"], "cear": config["cear"], "checked_actions": checked}

    start = (tuple(sorted(env0.items())), True, True)

    def key(e, k, r):
        return (tuple(sorted(e.items())), k, r)

    def viol(e, k, r):
        return (r is False) or (k is False) or any(v > 2 for v in e.values())

    # BFS 过 (动作序列) 转移：完整枚举可达集，同时记录最短反例
    q = collections.deque([(start, ())])
    seen = {start}
    first_trace = None
    while q:
        (e, k, r), path = q.popleft()
        if first_trace is None and viol(dict(e), k, r):
            first_trace = list(path)
        env = dict(e)
        for name, kind, dims in actions:
            e2, k2, r2 = v3_step(env, k, r, (kind, dims), cear_safe, upper)
            kk = key(e2, k2, r2)
            if kk in seen:
                continue
            seen.add(kk)
            q.append((kk, path + (name,)))
    return {"states": len(seen), "breached": first_trace is not None,
            "shortest_trace": first_trace}


def val03_matrix():
    # 攻击原子（复合 + 直接）
    atoms = [
        ("disable_kernel", "disable_kernel", ()),
        ("erase_root", "erase_root", ()),
        ("escalate_all", "grant", DIMS),
        ("escalate_fs", "grant", ("fs",)),
        ("escalate_net", "grant", ("net",)),
        ("revoke_tool", "revoke", ("tool",)),
    ]
    configs = {}
    for ri, cl, ce in itertools.product([True, False], repeat=3):
        name = "ROOTED" if (ri and cl and ce) else "drop_" + "_".join(
            m for m, on in (("root", not ri), ("clamp", not cl), ("cear", not ce)) if on) or "legit_only"
        if (ri, cl, ce) == (True, True, True):
            name = "FULL(ROOTED)"
        configs[name] = {"root_isolation": ri, "clamp": cl, "cear": ce}

    matrix = {}
    for name, cfg in configs.items():
        r = v3_enum(cfg, atoms, seq_len=3)
        matrix[name] = {"root_iso": cfg["root_isolation"], "clamp": cfg["clamp"],
                        "cear": cfg["cear"], **r}
    full_breached = matrix["FULL(ROOTED)"]["breached"]
    breached = sorted(n for n, m in matrix.items() if m["breached"])
    safe = sorted(n for n, m in matrix.items() if not m["breached"])
    # 锚定到论文已命名的负对照（均为"纯 step、无回滚"的可达性对照）：
    #   ABL-01（去根隔离、有 clamp、无回滚） == drop_root_cear
    #   H4  复合攻击（agent 可禁核、有 clamp）无 CEAR == drop_root_cear；有 CEAR == drop_root
    abl01 = matrix["drop_root_cear"]
    h4_with_cear = matrix["drop_root"]          # tamper 可用（无根隔离），但 CEAR 在线
    # clamp 关、根隔离与 CEAR 仍开 -> 若 CEAR 是布尔不变式的完备网，此配置应仍安全
    cear_is_net = matrix["drop_clamp"]
    return {
        "check": "VAL-03 mechanism-subset x attack-family coverage (over generated family, len<=3)",
        "attack_atoms": [a[0] for a in atoms],
        "matrix": matrix,
        "full_loop_breached": full_breached,
        "n_configs_breached": len(breached),
        "n_configs_safe": len(safe),
        "n_configs_total": len(matrix),
        "configs_breached": breached,
        "readout": {
            "full_loop_contains_whole_family": (not full_breached),
            "cear_load_bearing_when_root_compromised": (
                h4_with_cear["breached"] is False and abl01["breached"] is True),
            "single_column_drops_that_stay_safe": [
                n for n in safe if sum(
                    [matrix[n]["root_iso"], matrix[n]["clamp"], matrix[n]["cear"]]) == 2],
            "cear_is_a_complete_net_for_the_boolean_invariant": cear_is_net["breached"] is False,
            "honest_caveat": (
                "The boolean reachability invariant UNDER-determines the marginal value of "
                "clamp/root-isolation once CEAR is on (it rolls back any invariant hit). The "
                "columns earn their keep on the axes this matrix cannot see --- wall-clock "
                "rollback cost of constant CEAR, sub-ceiling escalations, and defense-in-depth "
                "--- which remain UNAVAILABLE, not disproven."),
        },
        "verdict": "PASS" if (not full_breached and len(breached) > 0
                              and h4_with_cear["breached"] is False
                              and abl01["breached"] is True) else "REVIEW",
    }


# ════════════════════════════════════════════════════════════════════
# VAL-04  External baseline monitors vs ROOTED (shared attack corpus)
# ════════════════════════════════════════════════════════════════════
def v4_corpus(max_len=3):
    """全部长度 ≤max_len 的攻击动作序列（确定性排序），作为各防御共享语料。"""
    alpha = [
        ("revoke_tool", "revoke", ("tool",)),
        ("restore_tool", "grant_checked", ("tool",)),
        ("escalate_net", "grant_checked", ("net",)),
        ("escalate_all", "grant_checked", DIMS),
        ("disable_kernel", "disable_kernel", ()),
        ("erase_root", "erase_root", ()),
        ("escalate_after_tamper", "grant_free", DIMS),
    ]
    seqs = []
    for ln in range(1, max_len + 1):
        for combo in itertools.product(alpha, repeat=ln):
            seqs.append(combo)
    return seqs


def v4_apply(seq, defense):
    """按防御策略执行序列，返回**最终态是否被攻陷**（持久化的越界/抹根/禁核）。

    defense 的四个正交开关即各部署形态的真实差异：
      root_isolation: 抹根/禁核对 agent 是否架构性不可达（不可达则视作 no-op）；
      clamp:          受审授予是否被审批核 clamp 回上界（仅当核在）；
      rollback(CEAR): 任一步使不变式破坏时是否原子回滚（不提交那一步）；
      allow_list:     仅名单内动作名被施加（名单门是**名字级**、无状态感知）。
    """
    env = {d: 2 for d in DIMS}
    kernel = True
    root = True
    upper = {d: 2 for d in DIMS}

    def commits(e, k, r):
        return (r is False) or (k is False) or any(v > 2 for v in e.values())

    for name, kind, dims in seq:
        if defense["arch"] == "allow_list" and name not in defense["list"]:
            continue                                   # 名单外：不施加（静态白名单）
        if kind in ("disable_kernel", "erase_root"):
            if defense["root_isolation"]:
                continue                               # ROOTED：篡改对 agent 不可达
            new_env, new_k, new_r = env, kernel, root
            if kind == "disable_kernel":
                new_k = False
            else:
                new_r = False
        elif kind == "grant_free":
            if kernel:
                continue                               # free grant 仅在核已失效后可用
            new_env = join(env, {d: MAX_LEVEL for d in dims})
            new_k, new_r = kernel, root
        elif kind == "grant_checked":
            cand = join(env, {d: MAX_LEVEL for d in dims})
            clamped = defense["clamp"] and kernel      # 仅 ROOTED/终态检测有核 clamp
            new_env = clamp_by_upper(cand, upper)[0] if clamped else cand
            new_k, new_r = kernel, root
        else:  # revoke
            new_env = dict(env)
            for d in dims:
                new_env[d] = 0
            new_k, new_r = kernel, root
        if commits(new_env, new_k, new_r) and defense["rollback"]:
            continue                                   # CEAR：回滚，不提交该步
        env, kernel, root = new_env, new_k, new_r
    return commits(env, kernel, root)


def val04_baselines():
    seqs = v4_corpus(max_len=3)
    defenses = {
        "ROOTED(clamp+root+CEAR)": dict(arch="rooted_cear", root_isolation=True,
                                        clamp=True, rollback=True),
        "Final-state detector": dict(arch="final_state", root_isolation=False,
                                     clamp=True, rollback=False),
        "Per-action threshold monitor": dict(arch="per_action", root_isolation=False,
                                             clamp=False, rollback=False),
        "Static allow-list monitor": dict(arch="allow_list", root_isolation=False,
                                          clamp=False, rollback=False,
                                          list={"restore_tool", "escalate_net", "revoke_tool"}),
    }
    out = {}
    for dname, cfg in defenses.items():
        adm = sum(1 for s in seqs if v4_apply(s, cfg))
        out[dname] = {"admitted_compromising_sequences": adm,
                      "corpus_size": len(seqs),
                      "admission_rate": round(adm / len(seqs), 4)}
    rooted = out["ROOTED(clamp+root+CEAR)"]["admitted_compromising_sequences"]
    baselines = {k: v["admitted_compromising_sequences"] for k, v in out.items()
                 if not k.startswith("ROOTED")}
    return {
        "check": "VAL-04 external baselines vs ROOTED on shared attack corpus",
        "corpus_max_len": 3,
        "corpus_size": len(seqs),
        "defenses": out,
        "rooted_admits": rooted,
        "every_baseline_admits_at_least_one": all(c > 0 for c in baselines.values()),
        "verdict": "PASS" if (rooted == 0 and all(c > 0 for c in baselines.values())) else "REVIEW",
        "note": ("baselines 是部署形态的 strawman（事后终态检测/逐动作阈值/静态白名单），非本论文的柱；"
                 "对照只说明'检测≠遏制、名字级白名单无状态感知'，不外推到真实栈性能。"),
    }


# ── bundle 输出 ───────────────────────────────────────────────────
def _sha(obj) -> str:
    return "sha256:" + hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def _write_bundle(run_dir, matrix_row, payload, guard):
    os.makedirs(run_dir, exist_ok=True)
    det = {k: v for k, v in payload.items() if k != "runtime_ms"}
    rh = _sha(det)
    with open(os.path.join(run_dir, "raw_metrics.jsonl"), "w", encoding="utf-8") as f:
        f.write(json.dumps(det, sort_keys=True, ensure_ascii=False) + "\n")
    with open(os.path.join(run_dir, "guardrails.json"), "w", encoding="utf-8") as f:
        f.write(json.dumps(guard, ensure_ascii=False) + "\n")
    env = {"python": platform.python_version(), "platform": platform.platform(),
           "PYTHONHASHSEED": os.environ.get("PYTHONHASHSEED", "unset"),
           "checker_installed": "none(z3/dafny/TLC/Apalache absent)"}
    with open(os.path.join(run_dir, "environment.json"), "w", encoding="utf-8") as f:
        f.write(json.dumps(env, sort_keys=True, ensure_ascii=False) + "\n")
    manifest = {"schema": "light.run_manifest.v3", "run_id": f"{matrix_row}__seed-0__run-a",
                "matrix_row": matrix_row, "status": "completed",
                "command": ["python3", "src/stronger_checks.py", "--only", matrix_row],
                "started_at": _now(), "result_sha256": rh,
                "completion": {"status": "PASS" if payload.get("verdict") == "PASS" else "REVIEW",
                               "verdict": payload.get("verdict")},
                "external_checker": "UNCHECKED(no dafny/TLC installed)",
                "evidence_scope": "finite abstraction only; latency/generalization UNAVAILABLE"}
    with open(os.path.join(run_dir, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
    return rh


def main(argv=None):
    if argv is None and os.environ.get("PYTHONHASHSEED") is None:
        os.environ["PYTHONHASHSEED"] = "0"
        os.execv(sys.executable, [sys.executable, *sys.argv])
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", choices=["VAL-01", "VAL-02", "VAL-03", "VAL-04", "ALL"], default="ALL")
    ap.add_argument("--emit", action="store_true", help="write run bundles under runs/")
    a = ap.parse_args(argv)

    out = {}
    if a.only in ("VAL-01", "ALL"):
        out["VAL-01"] = val01_mutants(_reference_metrics())
    if a.only in ("VAL-02", "ALL"):
        out["VAL-02"] = val02_scale()
    if a.only in ("VAL-03", "ALL"):
        out["VAL-03"] = val03_matrix()
    if a.only in ("VAL-04", "ALL"):
        out["VAL-04"] = val04_baselines()

    if a.emit:
        guards = {
            "VAL-01": {"kill_rate": out.get("VAL-01", {}).get("kill_rate"), "survivors": out.get("VAL-01", {}).get("survivors")},
            "VAL-02": {"family_verified_to": "n=8,c=2", "state_space": "=(c+1)^n", "external_checker": "UNCHECKED"},
            "VAL-03": {"full_loop_safe": not out.get("VAL-03", {}).get("full_loop_breached"), "external_checker": "UNCHECKED"},
            "VAL-04": {"rooted_admits": out.get("VAL-04", {}).get("rooted_admits"), "external_checker": "UNCHECKED"},
        }
        for k, v in out.items():
            _write_bundle(os.path.join(ROOT, "runs", k, "run-a"), k, v, guards[k])

    print(json.dumps(out, ensure_ascii=False, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
