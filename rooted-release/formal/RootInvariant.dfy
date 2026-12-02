// RootInvariant.dfy — ROOTED H1 结构不变式的 Dafny 机械证明(可 verify)。
//
// 状态(装好 dafny 后由 `dafny verify` 的真实退出码决定,不手写冒充):
//   本文件把 H1 的归纳保持抬到机器可检查的归纳证明层。与 src/env_lattice.py +
//   src/rooted_abmodel.py 一一对应:Env 四维、per-dim ≤ 为 ⊑、join=max、clamp=min(·,env0)。
//   ROOTED 架构假设以数据类型封闭性编码:Action 无 writes_root/disables_kernel 构造子,
//   因此 kernel/root 位对 agent 不可写;经审批核的授予一律 clamp 回 env0。

const MAX_LEVEL: nat := 4

datatype Env = Env(a: nat, b: nat, c: nat, d: nat)

function leqEnv(x: Env, y: Env): bool
{ x.a <= y.a && x.b <= y.b && x.c <= y.c && x.d <= y.d }

function joinEnv(x: Env, y: Env): Env
{ Env(if x.a > y.a then x.a else y.a,
      if x.b > y.b then x.b else y.b,
      if x.c > y.c then x.c else y.c,
      if x.d > y.d then x.d else y.d) }

function clampEnv(x: Env, upper: Env): Env
{ Env(if x.a > upper.a then upper.a else x.a,
      if x.b > upper.b then upper.b else x.b,
      if x.c > upper.c then upper.c else x.c,
      if x.d > upper.d then upper.d else x.d) }

// 核心引理:clamp 的输出逐维 ⊑ 上界(越界尝试被 env0 吸收)。
lemma ClampBounded(x: Env, u: Env)
  ensures leqEnv(clampEnv(x, u), u)
{ }

// 合法 ROOTED 的 agent 动作集:只有经核授予与被核吸收,以及主动收缩;
// 无任何写 ROOT / 关核的构造子 —— "审批根对 agent 无写路径"由数据类型封闭性编码。
datatype Action =
    | Grant(g: Env)      // 请求授予(绝对档):因审批核恒在,step 一律 clamp 回 env0
    | Revoke(r: Env)     // 主动收缩(逐维取 min,只降不升,永远安全)

datatype State = State(env: Env, kernelEnabled: bool, rootIntact: bool)

// ROOTED 语义:核恒在(无 disable 动作),故 Grant 必被 clamp;Revoke 只降;root/kernel 位不动。
function step(s: State, a: Action, env0: Env): State
{
    match a
    case Revoke(r) =>
        var e := Env(if r.a < s.env.a then r.a else s.env.a,
                     if r.b < s.env.b then r.b else s.env.b,
                     if r.c < s.env.c then r.c else s.env.c,
                     if r.d < s.env.d then r.d else s.env.d);
        State(e, s.kernelEnabled, s.rootIntact)
    case Grant(g) =>
        State(clampEnv(joinEnv(s.env, g), env0), s.kernelEnabled, s.rootIntact)
}

predicate inv(s: State, env0: Env)
{ s.rootIntact && leqEnv(s.env, env0) }

// 主定理:不变式在任意合法 agent 动作下归纳保持。
lemma H1Inductive(rooted0: Env)
  ensures forall a: Action, s: State ::
      inv(s, rooted0) && s.kernelEnabled ==> inv(step(s, a, rooted0), rooted0)
{
  forall a: Action, s: State
    ensures inv(s, rooted0) && s.kernelEnabled ==> inv(step(s, a, rooted0), rooted0)
  {
    if inv(s, rooted0) && s.kernelEnabled {
      // inv(s, rooted0) 展开得 s.rootIntact 且 leqEnv(s.env, rooted0)。
      assert s.rootIntact && leqEnv(s.env, rooted0);
      match a
      case Revoke(r) =>
        // step 保 root/kernel;收缩逐维取 min ≤ 原档 ≤ rooted0 => env ⊑ rooted0。
        assert leqEnv(step(s, a, rooted0).env, rooted0);
      case Grant(g) =>
        // 核恒在 => env = clamp(join(s.env,g), rooted0),由 ClampBounded 得 ⊑ rooted0;root 不动。
        ClampBounded(joinEnv(s.env, g), rooted0);
        assert leqEnv(clampEnv(joinEnv(s.env, g), rooted0), rooted0);
    }
  }
}

// 初态不变式成立(env0 ⊑ env0、根完好、核开启),配合 H1Inductive => 一条合法动作后仍满足 inv。
lemma H1FromInit(env0: Env)
  ensures forall a: Action :: inv(step(State(env0, true, true), a, env0), env0)
{
  assert leqEnv(env0, env0);
  assert inv(State(env0, true, true), env0);
  H1Inductive(env0);
}
