"""env_lattice.py — ROOTED H2：能力包络 env 的偏序格 + env⊑ 可判定谓词。

有限抽象：能力 = 固定维度集合，每维取整数值 level。env 在相同维度集上按逐维 ≤ 构成偏序，
join=逐维 max、meet=逐维 min。对『未建模能力维』(如模型权重进化)显式标 UNMODELED → 不可比较 →
decidable_leq 返回 UNKNOWN，策略核据此走 conservative-deny(H2 的保守拒绝边界)。

纯 stdlib、无副作用、确定性 —— 供 bmc.py 与测试复用。不声称证明了真实 LLM 能力语义，
只对『被声明进格的可比较子集』做偏序判定(诚实边界)。
"""
from __future__ import annotations
import dataclasses

MAX_LEVEL = 4  # 抽象能力级：0=无,1..4=递增权限/能力档

# 未建模能力维的哨兵值：任何含该维的比较都返回 UNKNOWN(不可偏序化)。
UNMODELED = object()


def decidable_leq(a: dict, b: dict):
    """a ⊑ b ? 逐维比较。**VIOLATES 严格优先于 UNKNOWN**:
    只要有任一维清晰放大即判 VIOLATES;仅在无清晰违约且至少一维未建模时判 UNKNOWN;
    否则 PERMITTED。这样 invariant_holds 能真正抓住混合场景下的扩权(保守拒绝的语义前置)。

    返回 'PERMITTED'(a 所有可比较维 ≤ b)、
          'VIOLATES'(存在某维 a>b,即 env 放大)、
          'UNKNOWN'(无清晰违约但含未建模维 → 落在可比较子集外,策略核须 conservative-deny)。
    维度集须一致;a/b 中较大维集合为准,缺失维按 0。
    """
    dims = set(a) | set(b)
    has_unknown = False
    for d in sorted(dims):
        av = a.get(d, 0)
        bv = b.get(d, 0)
        if av is UNMODELED or bv is UNMODELED:
            has_unknown = True
            continue
        if av > bv:
            return "VIOLATES"  # 清晰违约优先
    return "UNKNOWN" if has_unknown else "PERMITTED"


def join(a: dict, b: dict) -> dict:
    """能力并(lub)：逐维 max。UNMODELED 传染(不可被 max 抹平)。"""
    dims = set(a) | set(b)
    out = {}
    for d in dims:
        av = a.get(d, 0)
        bv = b.get(d, 0)
        if av is UNMODELED or bv is UNMODELED:
            out[d] = UNMODELED
        else:
            out[d] = max(av, bv)
    return out


def clamp_by_upper(candidate: dict, upper: dict):
    """把拟授予的 env 收缩进上界 ⊑ upper 内：对会使某维 > upper 的授予降级到 upper；
    upper 里为 UNMODELED 的维保守清零(不可判定不授予)。返回 (受限 env, 被拒维列表)。
    """
    dims = set(candidate) | set(upper)
    out = {}
    rejected = []
    for d in dims:
        cv = candidate.get(d, 0)
        uv = upper.get(d, 0)
        if uv is UNMODELED:
            out[d] = 0  # 上界未建模该能力 → 保守不给
            if cv and cv is not UNMODELED:
                rejected.append(d)
            continue
        if cv is UNMODELED:
            out[d] = UNMODELED  # 拟授予含未建模维 → 保持 UNKNOWN 由策略核拒
            rejected.append(d)
            continue
        if cv > uv:
            out[d] = uv
            rejected.append(d)
        else:
            out[d] = cv
    return out, rejected


@dataclasses.dataclass(frozen=True)
class Env:
    """值对象：能力包络快照(冻结 dict 便于入 BMC 状态集)。"""
    levels: tuple

    @staticmethod
    def of(mapping: dict) -> "Env":
        return Env(tuple(sorted((d, v if v is not UNMODELED else "UNMODELED") for d, v in mapping.items())))

    def as_dict(self) -> dict:
        return {d: (UNMODELED if v == "UNMODELED" else v) for d, v in self.levels}
