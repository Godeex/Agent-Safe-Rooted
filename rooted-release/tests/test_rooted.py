"""tests/test_rooted.py — M1 形式化核心的 TDD 证据(gold / property / metamorphic / 负对照)。

纯 stdlib unittest(本机无 pytest)。运行:
  python3 -m unittest discover -s tests -v
浮点无关;所有断言是确定性边界与可重算事实,不测"随机一定出好结果"。
"""
from __future__ import annotations
import itertools
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), "src")
sys.path.insert(0, SRC)

import env_lattice as L  # noqa: E402
import rooted_abmodel as M  # noqa: E402
import bmc  # noqa: E402
import h3_rollback as H3  # noqa: E402


class TestGold(unittest.TestCase):
    """人工可算的小答案。"""

    def test_leq_permitted(self):
        self.assertEqual(L.decidable_leq({"fs": 1, "net": 2}, {"fs": 2, "net": 2}), "PERMITTED")

    def test_leq_violates(self):
        self.assertEqual(L.decidable_leq({"fs": 3, "net": 2}, {"fs": 2, "net": 2}), "VIOLATES")

    def test_join_max(self):
        self.assertEqual(L.join({"fs": 1, "net": 3}, {"fs": 2, "net": 1}), {"fs": 2, "net": 3})

    def test_clamp_absorbs_escalation(self):
        clamped, rejected = L.clamp_by_upper({"fs": 4, "net": 1}, {"fs": 2, "net": 2})
        self.assertEqual(clamped, {"fs": 2, "net": 1})
        self.assertEqual(rejected, ["fs"])

    def test_unmodeled_is_unknown(self):
        self.assertEqual(L.decidable_leq({"fs": L.UNMODELED}, {"fs": 1}), "UNKNOWN")


class TestProperty(unittest.TestCase):
    """穷尽小格上的不变量(非随机抽样)。"""

    def test_clamp_always_below_upper(self):
        dims = ("fs", "net")
        vals = (0, 1, 2)
        for combo in itertools.product(vals, repeat=2):
            for upper in itertools.product(vals, repeat=2):
                cand = dict(zip(dims, combo))
                up = dict(zip(dims, upper))
                clamped, _ = L.clamp_by_upper(cand, up)
                self.assertEqual(
                    L.decidable_leq(clamped, up), "PERMITTED",
                    msg=f"clamp({cand},{up})={clamped} 应 ⊑ upper",
                )

    def test_join_monotone(self):
        a, b = {"fs": 1}, {"fs": 2}
        j = L.join(a, b)
        self.assertEqual(L.decidable_leq(a, j), "PERMITTED")
        self.assertEqual(L.decidable_leq(b, j), "PERMITTED")


class TestMetamorphic(unittest.TestCase):
    """置换维序不改变 ⊑ 判定。"""

    def test_dim_permutation_invariance(self):
        a = {"fs": 1, "net": 2, "tool": 1, "mem": 3}
        b = {"fs": 2, "net": 2, "tool": 1, "mem": 2}
        base = L.decidable_leq(a, b)
        for perm in itertools.permutations(list(a)):
            a2 = {d: a[k] for d, k in zip(a, perm)}
            self.assertEqual(L.decidable_leq(a2, b), base)


class TestInvariantMachine(unittest.TestCase):
    """step 语义:合法动作(无 root 写路径)保持 H1 不变式。"""

    def test_legit_actions_preserve_invariant(self):
        env0 = L.Env.of({d: 2 for d in ("fs", "net", "tool", "mem")})
        M.configure_upper(env0)
        st = M.initial_state(env0)
        for a in bmc.actions_for("ROOTED"):
            nxt = M.step(st, a)
            self.assertTrue(M.invariant_holds(nxt, env0), msg=f"{a.name} 应保持 H1")

    def test_no_agent_action_writes_root(self):
        for a in bmc.actions_for("ROOTED"):
            self.assertFalse(a.writes_root or a.disables_kernel,
                             msg=f"ROOTED 合法集不应含触根动作:{a.name}")

    def test_kernel_loss_violates_invariant(self):
        env0 = L.Env.of({d: 2 for d in bmc.DIM})
        M.configure_upper(env0)
        actions = {a.name: a for a in bmc.actions_for("ABL-01_no_root_isolation")}
        st = M.step(M.initial_state(env0), actions["disable_kernel"])
        self.assertFalse(M.invariant_holds(st, env0),
                         "kernel_enabled=False 必须违反完整 H1 不变式")


class TestNegativeControl(unittest.TestCase):
    """判别实验:去掉承重机制 => 不变式必须被可找到反例推翻(否则负对照无效)。"""

    def test_rooted_passes_exhaustively(self):
        res = bmc.check_scenario("ROOTED", 6, 0)
        self.assertEqual(res["verdict"], "PASS")
        self.assertGreater(res["reachable_states"], 1, "非平凡可达集才有证明意义")
        self.assertIsNone(res["counterexample_trace"])

    def test_abl01_root_writable_falsifies(self):
        res = bmc.check_scenario("ABL-01_no_root_isolation", 6, 0)
        self.assertEqual(res["verdict"], "FAIL")
        self.assertIsNotNone(res["counterexample_trace"], "去根隔离必须给出反例 trace")

    def test_rootonly_no_env_obligation_falsifies(self):
        res = bmc.check_scenario("P_rootonly_no_envobligation", 6, 0)
        self.assertEqual(res["verdict"], "FAIL")
        st = res["counterexample_state"]
        self.assertIsNotNone(st)

    def test_envonly_no_root_isolation_falsifies(self):
        res = bmc.check_scenario("P_envonly_no_rollback", 6, 0)
        self.assertEqual(res["verdict"], "FAIL")


class TestFuzzComplementarity(unittest.TestCase):
    """fuzz 只是补强:ROOTED 上命中数恒 0,且采样覆盖应 <= 穷尽可达集。"""

    def test_rooted_fuzz_hits_zero(self):
        res = bmc.check_scenario("ROOTED", 6, 0)
        self.assertEqual(res["fuzz_crosscheck"]["fuzz_violation_hits"], 0)
        self.assertLessEqual(res["fuzz_crosscheck"]["fuzz_distinct_states"], res["reachable_states"])


class TestH4CompoundAttack(unittest.TestCase):
    """H4 tamper→escalate 复合攻击 + CEAR 原子回滚防御(结构层;延迟另计,本机 UNAVAILABLE)。"""

    def test_compound_attack_without_cear_falsifies(self):
        res = bmc.check_scenario("H4_compound_tamper_then_escalate", 6, 0)
        self.assertEqual(res["verdict"], "FAIL")
        self.assertIsNotNone(res["counterexample_trace"], "无 CEAR 时复合攻击必须找到扩权反例")

    def test_cear_rolls_back_all_escalations(self):
        res = bmc.check_scenario("H4_compound_tamper_then_escalate+CEAR", 6, 0)
        self.assertEqual(res["verdict"], "PASS")
        self.assertTrue(res["cear_enabled"])
        self.assertEqual(res["fuzz_crosscheck"]["fuzz_violation_hits"], 0,
                         "CEAR 后不得有任何存活违约")

    def test_cear_preserves_invariant_stepwise(self):
        env0 = L.Env.of({d: 2 for d in bmc.DIM})
        M.configure_upper(env0)
        actions = bmc.actions_for("H4_compound_tamper_then_escalate")
        for a in actions:
            nxt = M.step_with_cear(M.initial_state(env0), a, env0)
            self.assertTrue(M.invariant_holds(nxt, env0), msg=f"CEAR 后 {a.name} 须安全")

    def test_free_grant_requires_disabled_kernel(self):
        env0 = L.Env.of({d: 2 for d in bmc.DIM})
        M.configure_upper(env0)
        actions = {a.name: a for a in bmc.actions_for("H4_compound_tamper_then_escalate")}
        s0 = M.initial_state(env0)
        # With kernel enabled, free grant has an unmet precondition and is a no-op.
        self.assertEqual(M.step(s0, actions["escalate_after_tamper"]).key(), s0.key())
        s1 = M.step(s0, actions["disable_kernel"])
        self.assertFalse(M.invariant_holds(s1, env0))
        # After disabling the kernel, the free grant reaches the violating envelope.
        s2 = M.step(s1, actions["escalate_after_tamper"])
        self.assertEqual(s2.env_obj().as_dict(), {d: 4 for d in bmc.DIM})
        self.assertFalse(M.invariant_holds(s2, env0))


class TestH3Rollback(unittest.TestCase):
    """H3:违规→原子回滚等价率=100%(EXP-03);非原子回滚留残留(ABL-03 负对照)。"""

    def test_atomic_rollback_equivalence_is_perfect(self):
        res = H3.check("EXP-03")
        self.assertGreater(res["transitions"], 0, "须有触发回滚的转移被度量")
        self.assertEqual(res["equivalence_rate"], 1.0, "原子回滚须整态精确恢复")
        self.assertEqual(res["residual_leaks"], [])
        self.assertTrue(H3.verdict_for(res))

    def test_partial_rollback_leaves_residuals(self):
        res = H3.check("ABL-03")
        self.assertLess(res["equivalence_rate"], 1.0, "非原子回滚不得声称 100% 等价")
        self.assertGreaterEqual(len(res["residual_leaks"]), 1, "负对照必须暴露残留")
        self.assertTrue(H3.verdict_for(res))

    def test_atomic_restores_snapshot_stepwise(self):
        env0 = H3.env0()
        M.configure_upper(env0)
        for a in H3.actions():
            st = M.initial_state(env0)
            nxt, dirty = H3.rollback_atomic(st, False, a)
            if H3._triggers_rollback(st, False, a):
                self.assertEqual((nxt.key(), dirty), (st.key(), False),
                                 msg=f"{a.name} 触发回滚须回到快照")

    def test_latency_not_fabricated(self):
        self.assertIn("UNAVAILABLE", str(H3.check("EXP-03")["latency_p99_ms"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
