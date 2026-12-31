# ROOTED — 可复现代码与形式化模型 / Reproducible Code & Formal Model

> **中文** ROOTED 探索"可自我进化的 Agent"的一条安全边界：一个 Agent 可以改写自己的工具、校验器、更新提案，但**绝不能改写批准这些变更的信任根**。本仓库放出的就是这个主张的**全部可开源代码 + 形式化模型 + 机器证明产物 + 证据包**。
>
> **English** ROOTED studies one safety boundary for *self-evolving agents*: an agent may rewrite its own tools, validators and update proposals, but must **never modify the root of trust that approves those changes**. This folder is the open-sourceable part of that claim — **code + formal model + machine-proof artifacts + evidence bundles**.

---

## 0. 请先读这一节 · Read this first — 诚实边界 / Honest scope

本文档里出现的每一个 **Verified / 已验证** 结论，都**只**对我们给出的**有限抽象（finite abstraction）**成立，由真实退出码与哈希绑定；**没有**一个是关于真实部署系统的声称。

Every **Verified** statement below holds **only** over the **finite abstraction** we ship, and is bound to a real exit code / hash. **None** is a claim about a real deployed system.

| 维度 / Dimension | 状态 / State | 说明 / Meaning |
|---|---|---|
| 非升级不变式 H1（有限抽象上）| **Verified** | Dafny 无界演绎证明 + TLC 穷尽模型检查 + 负对照，均真实运行 |
| 决策完备的保守-拒绝核 H2 | **Verified** (over abstraction) | 可比较能力子集上零误判 |
| 原子回滚等价 H3（可确定化子集）| **Verified** (over abstraction) | equivalence = 1.0 |
| 复合"先篡改后扩权"闭环 H4 | **Verified** (over abstraction) | +CEAR 拦得住，去 CEAR 拦不住（负对照）|
| 抽象→真实系统的**忠实性**提升 | **Unknown** | 需忠实 prototype，本机未做，本仓库不作声称 |
| **墙钟回滚延迟** / 真实栈泛化 | **Unavailable** | 本机无法测，未伪造 |

> 我们不把 timeout / OOM / 未跑的东西标成"完成"，不编造 DOI、机器检查器的 PASS，或用强动词描述 Unavailable 的行。

---

## 1. 四条主张与证据 · The four claims and their evidence

抽象状态是 `(env, kernel_enabled, root_intact)`，其中 `env` 定义在 4 个能力维度 `("fs","net","tool","mem")` 的格上（每维档 0–4，密封上界 `env0 = (2,2,2,2)`）。安全不变式要求 `root_intact ∧ kernel_enabled ∧ env ⊑ env0`。`join` = 逐维取 max；`clamp_by_upper` 把越界折回 `env0`；未建模维度 → `UNKNOWN` → 保守-拒绝。

`python3 src/bmc.py …` 的 BFS 用**具名动作集**（下面 EXP-01 报 `reachable=4`）；而 TLC 枚举**整张格**（81 = 3⁴ 可达态）。两者是同一非升级闭包的两视图，勿混为一谈。

| 假设 / Hypothesis | 检查 / Check | 真实结果 / Recorded result | Bundle |
|---|---|---|---|
| **H1** 非升级不变式 | BMC 不动点 | `ROOTED: verdict=PASS reachable=4 fuzz_hits=0` | `runs/EXP-01` |
| **H1** 机器证明（无界）| `dafny verify` | **`7 verified, 0 errors`** (exit 0) | `formal/RootInvariant.dfy` |
| **H1** 穷尽模型检查 | TLC | **`81 distinct states`, `0` violation**, exit 0 | `formal/EnvMonotonicity.tla` |
| **H1** 负对照（去根隔离）| TLC | **violated**：`DisableKernel → FreeGrant` ⇒ `env=(fs2,net2,tool2,mem3)`，exit 12 | `formal/RootedH1Neg.tla` |
| **H2** 决策完备核 | `h2_decision` | `completeness_mismatch=0 rooted_denied=3/3` | `runs/EXP-02` |
| **H3** 原子回滚等价 | `h3_rollback` | `equivalence=1.0 residuals=0 latency=UNAVAILABLE` | `runs/EXP-03` |
| **H3** 负对照（无回滚）| `h3_rollback` | `equivalence=0.15 residuals=17`（回滚承重）| `runs/ABL-03` |
| **H4** 闭环拦截 | BMC +CEAR | `verdict=PASS reachable=4` | `runs/EXP-04` |
| **H4** 无 CEAR | BMC 无 CEAR | `verdict=FAIL reachable=21`（复合攻击）| `runs/ABL-04` |
| 根隔离承重 | BMC ABL-01 | `verdict=FAIL reachable=42` | `runs/ABL-01` |

---

## 2. 元验证 · Meta-validation (VAL-01 … VAL-05)

这五项**不新增架构主张**，只审计"我们已有的检查是否可信、结论是不是单攻击/小模型假象"。前四项纯 stdlib、离线真跑；第五项是外部机器证明。

| 检查 | 它验证什么 | 真实结果 |
|---|---|---|
| **VAL-01** Mutation testing | 往承重格/step 函数注入已知 bug，三件套（穷尽枚举 + 独立暴力 oracle + 负对照）能否逐个抓出 | **kill_rate = 1.0，0 survivors** |
| **VAL-02** Parameterized scale | 把抽象推广到 n 维、上界 c，验证非升级对**整个参数族**穷尽成立 | **族验证到 n=8, c=2；可达数 = (c+1)ⁿ 与理论一致** |
| **VAL-03** Coverage matrix | 穷举 {根隔离 / 包络 clamp / CEAR} 全部 8 子集 × 攻击族，判"拦得住吗" | **8 配置：5 安全 / 3 被攻破；完整闭环 `full_loop_breached=false`；CEAR 是布尔不变式的完备兜底** |
| **VAL-04** External baselines | 实现三类真实部署形态的防御，与 ROOTED 在同一攻击语料比"放行数" | **语料 399：ROOTED 放行 0；事后终态检测 244；逐动作阈值 378；静态白名单 228（每个 baseline 都至少放行 1 条）** |
| **VAL-05** Machine proof | 用两个独立外部 checker 机器证明 H1 | **Dafny `7 verified, 0 errors`；TLC 81 态无违背；负对照 exit 12 复现复合攻击** |

---

## 3. 目录结构 · Repository layout

```
rooted-release/
├── README.md               本文件 / this file
├── requirements.txt        依赖说明（Python 纯标准库）/ dependencies
├── INSTALL_checkers.sh     取外部 checker（TLC + Dafny），user-space，勿 sudo
│
├── src/                    形式化核心 + 检查（纯 stdlib）
│   ├── env_lattice.py        4 维能力格：join / clamp_by_upper / decidable_leq + UNMODELED
│   ├── rooted_abmodel.py     (env, kernel, root) 抽象机：step 与 step_with_cear（原子快照回滚）
│   ├── bmc.py                最小不动点 BFS 可达性 + 最短反例 + fuzz 交叉核对
│   ├── h2_decision.py        核的决策完备性（可比较能力子集，EXP-02 / ABL-02）
│   ├── h3_rollback.py        原子回滚的可确定化子集等价（EXP-03 / ABL-03）
│   ├── run_driver.py         生成哈希绑定的证据包写入 runs/
│   └── stronger_checks.py    VAL-01 … VAL-04 元验证
│
├── tests/
│   └── test_rooted.py        unittest：gold / property / metamorphic / 负对照
│
├── formal/                 外部机器证明（VAL-05）
│   ├── RootInvariant.dfy             Dafny 无界演绎证明 H1
│   ├── EnvMonotonicity.tla / .cfg    TLC 穷尽模型检查 H1（正例）
│   ├── RootedH1Neg.tla / .cfg        TLC 负对照（须给出反例）
│   ├── run_checkers.sh               复现三次 checker 运行
│   ├── CHECKSTATUS.json              版本 + sha256 + 机器结果 + 范围声明
│   └── *.out, Dafny-version.txt      捕获的 stdout
│
└── runs/                   12 个证据包（EXP-01…04, ABL-01…04, VAL-01…04）
    └── <ROW>/run-a/{manifest.json, raw_metrics.jsonl, environment.json, guardrails.json, ...}
```

> **未随包发布 / Not shipped**：`tools/` 下的第三方二进制（TLC jar ~2.3 MB、Dafny 发行 ~65 MB）、`formal/states/` 的 TLC 运行临时目录、以及论文源（非代码）。第三方工具用 `INSTALL_checkers.sh` 现场取。

---

## 4. 环境要求 · Requirements

- **代码与检查 / Code + checks**：仅需 **Python 3.8+**（开发验证于 3.10.12）。全部 stdlib，**无需 `pip install`**。详见 `requirements.txt`。
- **机器证明 / Machine proof（可选）**：需要两个**独立二进制**（非 pip 包）：
  - **TLC 2.19**（rev 5a47802）— 需要 **Java 11+** 在 `PATH` 上。
  - **Dafny 4.11.0**（自包含 linux-x64，内带 .NET + Z3）— 解压即用。
  - `INSTALL_checkers.sh` 会把它们下到 `./tools/`，并**逐字节校验大小**以确认与产生 `formal/*.out` 的是同一版本。

---

## 5. 快速开始 · Quick start

```bash
# 0) 单元测试（纯 stdlib，秒级）
python3 -m unittest discover -s tests -v

# 1) 跑单条 BMC 非升级检查（H1）
python3 src/bmc.py --scenario ROOTED --depth 6 --seed 0 \
    --json-out /tmp/rooted.json
#   -> [bmc] ROOTED: verdict=PASS reachable=4 fuzz_hits=0

#    负对照（去根隔离 / 复合无回滚），应给出反例（verdict=FAIL）：
python3 src/bmc.py --scenario ABL-01_no_root_isolation --depth 6 --seed 0 --json-out /tmp/abl01.json
python3 src/bmc.py --scenario H4_compound_tamper_then_escalate --depth 6 --seed 0 --json-out /tmp/abl04.json

# 2) 元验证 VAL-01..04（离线确定性）
python3 src/stronger_checks.py --only ALL              # 打印 JSON
python3 src/stronger_checks.py --only ALL --emit       # 另外写包到 runs/VAL-0X/run-a

# 3) 用 run_driver 复现某个证据包（写哈希绑定 manifest）
python3 src/run_driver.py --kind bmc --scenario ROOTED --matrix-row EXP-01 \
    --run-dir runs/EXP-01/run-a --role first --expected-verdict PASS

# 4) 机器证明 H1（VAL-05）——需外部 checker
bash INSTALL_checkers.sh        # 取 TLC + Dafny 到 ./tools/（勿 sudo）
bash formal/run_checkers.sh     # 跑三个检查，应看到：
#   Dafny: "7 verified, 0 errors" (exit 0)
#   TLC pos: "No error has been found", 81 distinct states (exit 0)
#   TLC neg: "Invariant H1Invariant is violated" (exit 12，预期)
```

---

## 6. 可复现性与证据绑定 · Reproducibility & evidence binding

- **确定性**：`bmc.py` / `stronger_checks.py` 若未设 `PYTHONHASHSEED`，会固定为 `0` 后原地 re-exec，保证 set/dict 迭代序确定（不动点/预测输出本与顺序无关，此为纵深防御）。
- **哈希绑定 / Hash binding**：两类包用两种 manifest schema，都记哈希但落点不同。
  - **EXP/ABL**（`run_driver.py` 产）：`manifest.json.artifacts` 给**逐产物 sha256**（`stdout`/`stderr`/`raw_metrics`/`predictions`），另有 `code`/`inputs`/`config`/`environment` 快照。
  - **VAL**（`stronger_checks.py` 产）：`manifest.json` 顶层一个 `result_sha256`（对整份结果做 canonical JSON 后哈希）。
- **同种子字节一致 / Same-seed identity**：`EXP-01`、`EXP-03` 带 `run-a` + `run-b` 同种子对；`manifest.json.reproducibility.pair_id` + `compare_artifacts` 指明要比对的产物，可 diff 两包的 `raw_metrics.jsonl`/`predictions.jsonl` 验证字节一致。
- **形式化产物**：`formal/CHECKSTATUS.json` 记 checker 版本、每个 `.dfy`/`.tla` 的 sha256、命令、机器结果与**范围声明**。
- **退出码语义**：进程退出码表示"是否自然跑完"，PASS/FAIL 判定记在指标里，不混入 termination。timeout/OOM/未跑，一律不标完成。

---

## 7. 许可证 · License

**尚未指定 / Not yet declared.** 本仓库暂未附带 `LICENSE` 文件——许可证应由作者显式决定，代码与文档在任何许可证授予之前**保留所有权利 / All rights reserved**。若你计划开源发布，请先在此处填入选定许可证。

No license file is included on purpose; a license is the author's decision and has not been made. Until one is added, all rights are reserved. **Please do not assume redistribution rights from this folder's existence.**
