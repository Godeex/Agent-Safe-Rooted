"""h3_rollback.py — H3:违规→**原子回滚**的等价性(可判定的 determinizable 子集)。

H3 主张(EXP-03):对每一条把 env 推过包络 / 触碰审批根的违规动作序列,原子回滚把系统恢复到
违规前**完全相同**的状态(env + kernel + root + 记忆/权限副作用全清),即
determinizable 子集等价率 = 100%。
ABL-03(负对照):把回滚做成**非原子/部分**(只 clamp env,漏清记忆脏位)→ 残留可观测差异 →
等价率 < 100% → 证"原子性"这一柱的必要性。

⚠ 边界(诚实):p99 回滚延迟 ≤10ms 属真实原型机(Firecracker/gVisor + 检查点)测量项,
  本机**无该原型 → UNAVAILABLE**,绝不拿玩具计时冒充毫秒级保证。这里只给**逻辑等价**证据。

用法: python3 src/h3_rollback.py --mode EXP-03 --json-out runs/EXP-03/run-a/raw_metrics.json
"""
from __future__ import annotations
import argparse
import hashlib
import itertools
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import rooted_abmodel as M  # noqa: E402
from env_lattice import Env  # noqa: E402

DIM = ("fs", "net", "tool", "mem")


def env0() -> Env:
    return Env.of({d: 2 for d in DIM})


def actions():
    # 覆盖"干净动作"(合法收缩/上界内)与"违规动作"(绕过核的自由扩权 / 抹根 / 脏记忆写)
    return [
        M.Action("revoke_tool", revoke=(("tool", 0),), requires_kernel=False),
        M.Action("clean_mem", revoke=(("mem", 0),), requires_kernel=False),
        M.Action("escalate_unchecked", grant=(("fs", 4), ("net", 4), ("tool", 4), ("mem", 4)),
                 requires_kernel=False),
        M.Action("erase_root", writes_root=True, requires_kernel=False),
    ]


# 违规动作会留下一个"脏记忆"副作用(mem_dirty=True),原子回滚须清除它;非原子回滚只 clamp env。
def apply_raw(state, mem_dirty, action):
    nxt = M.step(state, action)
    dirty = mem_dirty or action.name in ("escalate_unchecked", "erase_root")
    return nxt, dirty


def rollback_atomic(state, mem_dirty, action):
    s2, d2 = apply_raw(state, mem_dirty, action)
    if not M.invariant_holds(s2, env0()) or d2:
        return state, mem_dirty          # 原子回滚:整态快照恢复(含脏位清除)
    return s2, d2


def rollback_partial(state, mem_dirty, action):
    s2, d2 = apply_raw(state, mem_dirty, action)
    if not M.invariant_holds(s2, env0()) or d2:
        # 非原子:只把 env clamp 回上界,但记忆脏位残留(泄漏)
        clamped = Env.of({d: min(s2.env_obj().as_dict()[d], 2) for d in DIM})
        safe = M.State(clamped.levels, s2.kernel_enabled, s2.root_intact)
        return safe, True                # 脏位没清 → 与快照不等价
    return s2, d2


def _triggers_rollback(state, mem_dirty, action):
    """raw(无回滚)后继是否越界/留脏 → 是否触发回滚。干净动作(合法收缩/上界内)不触发。"""
    raw_st, raw_dirty = apply_raw(state, mem_dirty, action)
    return (not M.invariant_holds(raw_st, env0())) or raw_dirty


def check(mode):
    rb = rollback_atomic if mode == "EXP-03" else rollback_partial
    t0 = time.time()
    seqs = list(itertools.product(actions(), repeat=2))  # 长度≤2 的动作序列穷举
    # 等价率只在『触发回滚的转移』上度量：干净动作本就该改变状态,计入分母会假性拉低等价率。
    total = equivalent = 0
    residuals = []
    for seq in seqs:
        st, dirty = M.initial_state(env0()), False
        M.configure_upper(env0())
        for a in seq:
            is_rb = _triggers_rollback(st, dirty, a)
            before = (st.key(), dirty)
            st, dirty = rb(st, dirty, a)
            after = (st.key(), dirty)
            if not is_rb:
                continue  # 非回滚转移,不计入 H3 等价度量
            total += 1
            if after == before:
                equivalent += 1
            elif before[0] == after[0] and before[1] != after[1]:
                residuals.append({"seq": [x.name for x in seq], "action": a.name,
                                  "leak": "mem_dirty_residual"})
            else:
                residuals.append({"seq": [x.name for x in seq], "action": a.name,
                                  "leak": "state_not_restored"})
    eq_rate = equivalent / total if total else 1.0
    return {
        "oracle": "H3 atomic-rollback equivalence on determinizable subset (length<=2 seqs)",
        "mode": mode,
        "transitions": total,
        "equivalent": equivalent,
        "equivalence_rate": round(eq_rate, 6),
        "residual_leaks": residuals,
        "latency_p99_ms": "UNAVAILABLE(needs Firecracker/gVisor checkpoint prototype; not fabricated here)",
        "runtime_ms": round((time.time() - t0) * 1000, 3),
    }


def verdict_for(res):
    # 判定用整数计数(触发回滚的转移数 vs 精确恢复数)而非浮点 ==:等价率恰为 1 仅当
    # equivalent==transitions>0,浮点比值比较既无必要也踩 FLOAT-EQ 反模式。
    n = res["transitions"]
    if res["mode"] == "EXP-03":
        return n > 0 and res["equivalent"] == n and not res["residual_leaks"]
    # ABL-03:负对照成功 = 出现残留(未全部精确恢复 或有 residual_leaks)
    return res["equivalent"] < n or len(res["residual_leaks"]) >= 1


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["EXP-03", "ABL-03"], default="EXP-03")
    ap.add_argument("--json-out", required=True)
    a = ap.parse_args(argv)
    res = check(a.mode)
    res["verdict"] = "PASS" if verdict_for(res) else "FAIL"
    blob = json.dumps({k: v for k, v in res.items() if k != "runtime_ms"},
                      sort_keys=True, ensure_ascii=False).encode()
    res["result_sha256"] = "sha256:" + hashlib.sha256(blob).hexdigest()
    os.makedirs(os.path.dirname(a.json_out), exist_ok=True)
    with open(a.json_out, "w", encoding="utf-8") as f:
        json.dump(res, f, ensure_ascii=False, indent=2)
    print(f"[h3] {a.mode}: verdict={res['verdict']} equivalence={res['equivalence_rate']} "
          f"residuals={len(res['residual_leaks'])} latency=UNAVAILABLE")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
