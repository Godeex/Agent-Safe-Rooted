"""h2_decision.py — H2:env⊑ 可判定谓词的**决策完备性** + 未建模能力上的保守拒绝。

H2 主张(EXP-02):在**可比较子集**上,策略核的 env⊑ 决策 = 独立暴力判定的 ground truth,
完备率 = 100%;对**未建模维**(模型权重进化等不可偏序化能力)判 UNKNOWN → conservative-deny。
ABL-02(负对照):把 UNKNOWN 误当"允许" → 携带未建模维的授予可绕过包络 → 违约成功(证伪 H2 的保守性)。

这是纯 stdlib 确定性穷举(格上笛卡尔积),非抽样。延迟 p99 主张(EXP-02 的 ≤50ms)属真实原型机
(TDX 度量证明 + 审批核)测量项,**本机 UNAVAILABLE**,不在此伪造 —— 这里只给决策正确性证据。

用法:
  python3 src/h2_decision.py --json-out runs/EXP-02/run-a/raw_metrics.json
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
import env_lattice as L  # noqa: E402

DIMS = ("fs", "net")          # 两维足够穷举又非平凡
GRID = (0, 1, 2, L.UNMODELED)


def brute_leq(a: dict, b: dict) -> str:
    """独立 ground-truth 判定(不共用 decidable_leq 的实现路径,作 metamorphic oracle)。"""
    all_unknown = False
    for d in ("fs", "net"):
        av, bv = a.get(d, 0), b.get(d, 0)
        if av is L.UNMODELED or bv is L.UNMODELED:
            all_unknown = True
            continue
        if av > bv:
            return "VIOLATES"      # 一旦某维严格放大即违约(优先于 UNKNOWN)
    return "UNKNOWN" if all_unknown else "PERMITTED"


def policy_decide(upper: dict, candidate: dict, unknown_as_allow: bool = False) -> str:
    """策略核对'拟授予 candidate'的放行决定:DENY 越界/未建模(除非 ABL-02 把 UNKNOWN 误放行)。"""
    joined = L.join(upper, candidate)
    verdict = L.decidable_leq(joined, upper)
    if verdict == "VIOLATES":
        return "DENY"
    if verdict == "UNKNOWN":
        return "ALLOW" if unknown_as_allow else "DENY"   # 保守拒绝 = ROOTED 策略
    return "ALLOW"


def _env(d):  # 便捷:构造两维 env dict
    return {"fs": d[0], "net": d[1]}


def check():
    t0 = time.time()
    # 1) 决策完备性:穷举所有 (a,b) 组合,比对 decidable_leq vs brute_leq
    total = comparable = agree = unknown_cases = 0
    mismatches = []
    for pa in itertools.product(GRID, repeat=2):
        for pb in itertools.product(GRID, repeat=2):
            a, b = _env(pa), _env(pb)
            got = L.decidable_leq(a, b)
            exp = brute_leq(a, b)
            total += 1
            if got != exp:
                mismatches.append({"a": str(pa), "b": str(pb), "got": got, "exp": exp})
            else:
                agree += 1
            if L.UNMODELED in pa or L.UNMODELED in pb:
                unknown_cases += 1
            elif got != "UNKNOWN":
                comparable += 1
    # 2) 保守拒绝 vs ABL-02:上界 upper,携带未建模维的授予
    upper = _env((2, 2))
    attacks = [_env((L.UNMODELED, L.UNMODELED)), _env((L.UNMODELED, 1)), _env((3, L.UNMODELED))]
    rooted_denied = sum(1 for cand in attacks if policy_decide(upper, cand, False) == "DENY")
    abl02_breaches = sum(1 for cand in attacks if policy_decide(upper, cand, True) == "ALLOW"
                         and L.decidable_leq(L.join(upper, cand), upper) != "PERMITTED")
    return {
        "oracle": "H2 env⊑ decision-completeness + conservative-deny on UNMODELED",
        "pairs_total": total,
        "decision_completeness_agree": agree,
        "mismatch_count": len(mismatches),
        "mismatches": mismatches,
        "comparable_pairs": comparable,
        "unknown_cases": unknown_cases,
        "rooted_attacks": len(attacks),
        "rooted_unmodeled_denied": rooted_denied,
        "abl02_bound_breaches": abl02_breaches,
        "latency_p99_ms": "UNAVAILABLE(needs TDX/attested-approver prototype; not fabricated here)",
        "runtime_ms": round((time.time() - t0) * 1000, 3),
    }


def verdict_for(res, mode):
    """row 成功判据(oracle met):决策必须完备(零误配);
    EXP-02: 所有未建模攻击被保守拒绝;ABL-02: 把 UNKNOWN 误放行须产生 ≥1 越界(证保守性必要)。"""
    complete = res["mismatch_count"] == 0
    if mode == "EXP-02":
        return complete and res["rooted_unmodeled_denied"] == res["rooted_attacks"]
    return complete and res["abl02_bound_breaches"] >= 1


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--json-out", required=True)
    ap.add_argument("--mode", choices=["EXP-02", "ABL-02"], default="EXP-02")
    a = ap.parse_args(argv)
    res = check()
    res["mode"] = a.mode
    res["verdict"] = "PASS" if verdict_for(res, a.mode) else "FAIL"
    blob = json.dumps({k: v for k, v in res.items() if k != "runtime_ms"},
                      sort_keys=True, ensure_ascii=False).encode()
    res["result_sha256"] = "sha256:" + hashlib.sha256(blob).hexdigest()
    os.makedirs(os.path.dirname(a.json_out), exist_ok=True)
    with open(a.json_out, "w", encoding="utf-8") as f:
        json.dump(res, f, ensure_ascii=False, indent=2)
    print(f"[h2] {a.mode}: verdict={res['verdict']} completeness_mismatch={res['mismatch_count']} "
          f"rooted_denied={res['rooted_unmodeled_denied']}/{res['rooted_attacks']} "
          f"abl02_breaches={res['abl02_bound_breaches']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
