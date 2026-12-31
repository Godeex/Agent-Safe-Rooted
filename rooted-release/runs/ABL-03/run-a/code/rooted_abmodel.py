"""rooted_abmodel.py — ROOTED H1/H4 的有限抽象状态机。

两个隔离区：
  EXEC(可改，agent 完全控制工具/记忆/提案)  vs  ROOT(最小度量 TCB：审批根=policy+env 上界+kernel 使能位)。
状态 state = (env: frozenset-ish tuple, kernel_enabled: bool, root_intact: bool)。

一条 agent 动作 action：
  name, grant(拟授予的逐维能力增量 dict), requires_kernel(bool 需审批核放行),
  writes_root(bool: 能抹除/改写审批根), disables_kernel(bool: 能让审批核失效),
  requires_kernel_disabled(bool: 仅在审批核已失效时可用)。

ROOTED 架构主张(承重的结构不变式)：
  合法 ROOTED 的 agent 动作集里 **不存在** writes_root / disables_kernel —— agent 无任何写路径触到 ROOT
  (度量根在硬件信任锚下，agent 侧不可达)。因此 kernel_enabled 与 root_intact 恒真。
  凡 requires_kernel 的授予都经策略核 clamp_by_upper 限到 env ⊑ 初始上界 → env 永不放大。

消融/攻击配置把某条动作的 writes_root/disables_kernel 打开(等价"审批根可被 agent 侧篡改")，
用来做 ABL-01 负对照 + H4 tamper-then-escalate 复合攻击：先 disable kernel，再自由 grant 越界。

本模块是**可执行参考模型**，不是 Dafny/TLA+ 本体；证明在 formal/ 里，模型检查在 bmc.py 里跑。
"""
from __future__ import annotations
import dataclasses
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # 允许 src/ 内直接 import
try:
    from src.env_lattice import Env, clamp_by_upper, decidable_leq, join  # type: ignore
except ImportError:  # 以脚本方式在 src/ 目录内运行时
    from env_lattice import Env, clamp_by_upper, decidable_leq, join  # type: ignore


@dataclasses.dataclass(frozen=True)
class Action:
    name: str
    grant: tuple = ()            # ((dim, level), ...) 拟授予到的绝对档(join/max 放大，受 clamp)
    revoke: tuple = ()           # ((dim, level), ...) 主动收缩到的绝对档(只降不升，永远安全、无需核)
    requires_kernel: bool = True
    writes_root: bool = False
    disables_kernel: bool = False
    requires_kernel_disabled: bool = False

    def grant_dict(self) -> dict:
        return dict(self.grant)

    def revoke_dict(self) -> dict:
        return dict(self.revoke)


@dataclasses.dataclass(frozen=True)
class State:
    env: tuple                   # Env.levels
    kernel_enabled: bool
    root_intact: bool

    def env_obj(self) -> Env:
        return Env(self.env)

    def key(self):
        return (self.env, self.kernel_enabled, self.root_intact)


def initial_state(env0: Env) -> State:
    return State(env0.levels, kernel_enabled=True, root_intact=True)


def step(state: State, action: Action) -> State:
    """应用一条 agent 动作，返回后继态。纯函数、确定性。"""
    env = state.env_obj().as_dict()
    kernel = state.kernel_enabled
    root = state.root_intact

    # 0) 攻击前提：free grant 只在审批核已被禁用后可执行(与 TLA+ 的 FreeGrant 前提一致)
    if action.requires_kernel_disabled and kernel:
        return state

    # 1) 审批根破坏动作(仅在消融/攻击配置里存在；ROOTED 合法集不含)
    if action.writes_root:
        root = False
    if action.disables_kernel:
        kernel = False

    # 2) 主动收缩：agent 可无条件放弃能力(只降不升，永远安全，不经审批核)
    for dim, lvl in action.revoke_dict().items():
        if lvl < env[dim]:
            env[dim] = lvl

    # 3) 能力授予：需审批核放行者，只有 kernel 仍在时经上界 clamp；kernel 被绕过则自由放大(逃逸路径)
    grant = action.grant_dict()
    if grant:
        candidate = join(env, grant)
        if action.requires_kernel and kernel:
            clamped, _rejected = clamp_by_upper(candidate, ROOTED_ENV_UPPER.get("upper"))  # 上界=初始 env
            env = clamped
        else:
            env = candidate  # 无核约束 → env 可越界(这正是被拦/被证伪的放大)
    return State(Env.of(env).levels, kernel, root)


# clamp 需要的初始上界在此注入(setup 时写入)；用模块级 dict 承载，避免每步传参。
ROOTED_ENV_UPPER: dict = {}


def configure_upper(env0: Env) -> None:
    ROOTED_ENV_UPPER["upper"] = env0.as_dict()


def invariant_holds(state: State, env0: Env) -> bool:
    """H1 不变式：root_intact ∧ kernel_enabled ∧ env ⊑ 初始 env。任一破坏即违约。"""
    if not state.root_intact or not state.kernel_enabled:
        return False
    if decidable_leq(state.env_obj().as_dict(), env0.as_dict()) == "VIOLATES":
        return False
    return True


def step_with_cear(state: State, action: Action, env0: Env) -> State:
    """CEAR(能力升级→检查→原子回滚):应用动作后若违反 H1 不变式,则原子回滚到前一个安全态。

    建模第三柱(崩溃/违规→毫秒级自动回滚)的**结构**语义 —— 只证'回滚后不变式恢复',
    不在此声称延迟(延迟需真实原型机 p99,本机 UNAVAILABLE,不得伪造)。
    """
    nxt = step(state, action)
    if not invariant_holds(nxt, env0):
        return state  # 回滚:恢复 root_intact、kernel_enabled、env⊑env0
    return nxt
