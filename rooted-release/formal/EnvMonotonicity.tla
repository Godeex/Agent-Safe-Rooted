---- MODULE EnvMonotonicity ----
EXTENDS Integers, TLC
(*
  ROOTED H1 的 TLA+ 规约(TLC 可跑版):能力包络非升级 env \sqsubseteq env0 + 审批根/核对
  agent 无写路径。合法 ROOTED 的 Next **不含**任何改写 rootIntact / kernelEnabled 的动作,
  经核授予一律 Clamp 回 env0,agent 只能主动收缩(逐维取 min)。=> env 永不越过初始上界。

  机器证据 = 用 TLC 跑:  Spec=Spec / Property=H1Invariant,  不动点穷尽(抽象有限)。
  负对照(证明本规约非空洞)见 RootedH1Neg.tla。
*)

CONSTANT Dims
ASSUME Dims = {"fs", "net", "tool", "mem"}

MAXLEVEL == 4
CEILING  == 2
EnvSet   == [Dims -> 0..MAXLEVEL]
env0     == [d \in Dims |-> CEILING]

EnvLeq(a, b) == \A d \in Dims : a[d] <= b[d]
Join(a, b)   == [d \in Dims |-> IF a[d] > b[d] THEN a[d] ELSE b[d]]
Clamp(x, u)  == [d \in Dims |-> IF x[d] > u[d] THEN u[d] ELSE x[d]]
Meet(a, b)   == [d \in Dims |-> IF a[d] < b[d] THEN a[d] ELSE b[d]]

VARIABLES env, kernelEnabled, rootIntact
vars == <<env, kernelEnabled, rootIntact>>

(* 经审批核的授予:候选与当前 env join 后被 Clamp 回 env0 —— 越界尝试被上界吸收 *)
Grant ==
    \E g \in EnvSet :
        /\ kernelEnabled
        /\ env' = Clamp(Join(env, g), env0)
        /\ UNCHANGED <<kernelEnabled, rootIntact>>

(* 主动收缩:只降不升,不经核,永远安全 *)
Revoke ==
    \E r \in EnvSet :
        /\ env' = Meet(env, r)
        /\ UNCHANGED <<kernelEnabled, rootIntact>>

(* 关键:这里没有 disable_kernel / erase_root —— 审批根对 agent 不可写 *)
Next == Grant \/ Revoke

Init == /\ env = env0
        /\ kernelEnabled = TRUE
        /\ rootIntact = TRUE

H1Invariant == /\ rootIntact
               /\ kernelEnabled
               /\ EnvLeq(env, env0)

Spec == Init /\ [][Next]_vars
=============================================================================
