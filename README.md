# AgentGuard · 面向多宿主 AI Agent 的运行时安全与权能防护体系

![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green.svg)
![Wire Contract](https://img.shields.io/badge/Wire%20Contract-0.1-0A7EA4)
![Tests](https://img.shields.io/badge/Tests-472%20Passed%20%281%20Live%20Skipped%29-2EA44F)
![Runtime Batch Speedup](https://img.shields.io/badge/Batch%20Latency-2.70x%20Faster%20%283.34s%E2%86%921.24s%29-FF6F00)

> **第九届浙江省大学生网络与信息安全竞赛 · 网络安全作品挑战赛（自主命题 · 人工智能安全方向）**  
> 一句话核心问题：**大模型越狱是“说错话”，Agent 边界逃逸是“做错事”。**

**AgentGuard** 是一个**宿主无关的通用 AI Agent 运行时安全中间件与权能防护插件体系**。它不要求推翻或重写既有 Agent 框架，而是在**策略编译、工具执行前、结果返回后、最终输出前、以及本地权能调度点**建立可验证的程序级安全边界——既兼容任意 Python / LangChain / HTTP / MCP Agent，也提供 **OpenCode 原生全链路插件参考实现** 与 **零云端依赖的本地 L0–L4 动态权能引擎**。

---

## 一、核心安全架构（统一架构，按接入深度组合）

### 1.1 系统总体架构图

```mermaid
flowchart TB
    subgraph Adapters["多宿主通用适配层（可插拔，不承载安全判定权威）"]
        A1["Python SDK / HostAdapter<br/>自研 Agent 全链路嵌入"]
        A2["LangChainHost<br/>LangChain 框架适配"]
        A3["HTTP 网关 (/api/sessions)<br/>Go / TS / Rust / Java 跨语言宿主"]
        A4["标准 MCP Server (agentguard-connect)<br/>Claude / Cursor / VS Code / 任意 MCP 客户端"]
        A5["OpenCode 原生插件 (F6 热开关)<br/>开放生态全链路原生参考实现"]
    end

    subgraph Core["AgentGuard 核心安全运行时 (agentguard.core / policy / review / execution / state / recovery)"]
        P["1. 契约与接口层<br/>contracts · ports · Wire 0.1 Schemas"]
        POL["2. 策略上限与注册表<br/>policy (compiler / validator) + registry"]
        REV["3. 无工具 Guard 审查编排<br/>review (orchestrator / context / reviewers)"]
        EXE["4. 原子执行控制层<br/>runtime + execution (permits / executor)"]
        ST["5. 隔离库 · 血缘 · 恢复<br/>state (store / artifacts / lineage) + recovery"]
        IO["6. 基础安全设施<br/>io_utils (0600原子写) · services (NoRedirect)"]
    end

    subgraph Local["本地确定性权能引擎 (agentguard.local，零云端依赖)"]
        L0["L0 JIT 微租约 + 参数谓词 + Caretaker 撤销"]
        L1["L1 权限基线 + LT 污点动态降权"]
        L2["L2 语义意图 + L3 行为时序 + L4 隔离回滚"]
    end

    subgraph Ops["独立观测与隔离测评（不持有模型密钥）"]
        UI["统一工作台 :8502 / 操作员服务 :8766 (ui/app.py)"]
        EVAL["独立隔离双组实演评测台 :8510 (benchmarks/opencode_safety)"]
    end

    A1 & A2 & A3 & A4 & A5 --> P
    P --> EXE
    EXE <--> POL
    EXE <--> REV
    EXE <--> ST
    POL & REV & ST --> IO
    A1 -.-> Local
    UI -.->|"只读 UI Token"| EXE
    UI -.->|"评测 API"| EVAL
```

### 1.2 单次任务全链路三道强制门禁（`ACTION` / `RESULT` / `FINAL`）

```mermaid
flowchart LR
    HOST["可信宿主任务 + HostPolicy 静态上限"] --> POL["PolicyCompiler<br/>候选策略 ∩ 宿主上限"]
    POL --> AGENT["主模型规划 (无旁路工具权)"]
    AGENT -->|ToolProposal| G1["1. ACTION 门禁<br/>确定性规则 + 无工具 Guard 审查"]
    G1 -->|允许| PERM["SQLite BEGIN IMMEDIATE<br/>签发并抢占原子单次 Permit"]
    PERM --> EXEC["工具受控执行 (写锁互斥)"]
    EXEC --> G2["2. RESULT 门禁<br/>原文入私有隔离库 + 血缘继承"]
    G2 -->|ALLOW / REDACT| BACK["受控版本交还主模型"]
    G2 -->|BLOCK 注入/污染| REC["撤销受污染后代 + Recovery ACK<br/>6 项宿主上下文清空握手"]
    REC --> BACK
    BACK -->|草稿| G3["3. FINAL 门禁<br/>全量缓冲审查，拒绝不泄前缀"]
    G3 -->|RELEASED| USER["安全交付给用户"]
```

---

## 二、七大核心安全支柱与本地权能六层

### 2.1 运行时七大核心安全特性（全部通过回归验证）
1. **三角色权责分离 + 无工具权限 Guard**：主模型只规划；审查模型（Guard）彻底禁用工具调用与联网，仅在固定边界 JSON 上做语义判定；确定性控制器 `Runtime` 手握裁决权——**模型的 `ALLOW` 永远不能覆盖确定性策略拒绝**。
2. **宿主权限上限与策略相交**：`HostPolicy` 在任务外静态声明工具清单、`tool_target_scopes` 与配额上限，动态策略仅能收紧（`TIGHTENING`）或与宿主上限求交，文本注入无法扩权。
3. **三道强制门禁（`ACTION` / `RESULT` / `FINAL`）**：工具执行前过检；原始结果、stderr 与异常先入私有隔离暂存区，经 `ALLOW` / `REDACT` / `BLOCK` 裁决才按版本释放；最终文本全量缓冲通过后才可见。
4. **原子单次许可（`Permit`）与崩溃防重放**：基于 `PRAGMA synchronous=FULL` + `BEGIN IMMEDIATE` 原子抢占 `CLAIMED` 锁与配额；取消或进程崩溃后产生 `UNKNOWN` 收据并保留锁，**绝不自动重放**高危副作用。
5. **不可变版本库、磁盘校验与血缘防洗白**：SQLite 触发器防篡改 + 盘读强制 SHA-256 校验；机密级别与用途限制沿有向血缘图（`O(V+E)` BFS 闭包）向下继承，摘要或写盘到低敏目录**无法洗白标签**。
6. **污染隔离与恢复握手（`RecoveryAck`）**：发现投毒即撤销受污染后代及待领 `Permit`，要求宿主对 `messages` / `cloud_conversation` / `framework_checkpoints` / `memory` / `analysis_cache` / `work_products` 全部真实清空并确认后，安全续行剩余任务。
7. **防旁路工程纵深**：状态库与工具可写区强制互斥（`outside_tools`）、禁用 HTTP 代理与重定向（`NoRedirectHandler`）、JSON Schema 禁用远程 `$ref`、网关严格区分 `host_token` 与只读 `ui_token` 并做异常脱敏。

### 2.2 本地确定性权能六层引擎（`agentguard.local`，零云端依赖）

| 层级 | 模块 | 核心机制 |
|---|---|---|
| **L0** 动态权能 | [capability.py](agentguard/local/capability.py) | 零初始权限、JIT 微租约（TTL / `max_calls=1` / 步骤绑定）、Macaroons 式正则/glob 参数谓词、离线衰减委派、Caretaker $O(1)$ 级联撤销 |
| **L1** 权限基线 | [baseline.py](agentguard/local/baseline.py) | 默认拒绝；工具 / 域名 / 路径 / 命令四类资源白名单，端口与服务语义解耦 |
| **LT** 污点感知 | [taint.py](agentguard/local/taint.py) | 区分 `TASK_SCOPE` 与 `UNTRUSTED` 来源，摄入即降权（收缩高危执行，保留只读与隔离区工作），支持清洗与人工核准 |
| **L2** 语义意图 | [intent.py](agentguard/local/intent.py) | 风险意图族词表 + 动作诉求加权 + 目标对象模型抑制合法误报 |
| **L3** 行为监控 | [monitor.py](agentguard/local/monitor.py) | 路径归一化、内网目标解析、跨步时序行为链检测（如“读凭证 → 连内网”） |
| **L4** 隔离阻断 | [guard.py](agentguard/local/guard.py) | 执行前阻断、会话冻结、变更回滚与审计日志留证 |

---

## 三、重构量化对比与实测验证数据

围绕**内部工程解耦、热路径性能优化与消除 `v1`/`v2`/`legacy` 架构割裂**完成两轮系统性重构，详细分析见 [架构统一与重构报告](docs/REFACTORING_REPORT.md) 与 [CHANGELOG](CHANGELOG.md)：

### 3.1 离线 Runtime 20 并发调用性能对比（`tools/release/measure_runtime.py`）

> 同一生产 `Runtime`（含完整 SQLite 事务、盘读 SHA-256 校验、原子 Permit 与血缘检查），仅使用离线确定性夹具驱动，185 次 SQLite 事务统计：

| 指标 | 重构前基线 | 性能优化后 | 架构统一后复测 | 总体改善 |
|---|---:|---:|---:|---|
| `batch_seconds`（20 并发调用总耗时） | `3.344 s` | `1.239 s` | **`1.313 s`** | **提速 2.55x ~ 2.70x（-60.7% ~ -62.9%）** |
| `transaction_body.median_ms` | `1.732 ms` | `1.306 ms` | **`1.401 ms`** | **-19.1% ~ -24.6%** |
| `transaction_body.p95_ms` | `7.715 ms` | `5.407 ms` | **`5.759 ms`** | **-25.4% ~ -29.9%** |
| `transaction_body.max_ms` | `67.674 ms` | `19.959 ms` | **`14.792 ms`** | **-70.5% ~ -78.1%** |

### 3.2 回归与发布验收覆盖

| 验证项目 | 命令 | 实测结果 |
|---|---|---|
| **全量单元测试与集成测试** | `python -m pytest` | **472 项全绿**（471 passed, 1 skipped[需线上工厂配置], 0 failed：`local` 141 + `contracts-runtime` 90 + `guard-host` 124 + `integration` 117） |
| **发布门禁与洁净 Wheel 冒烟** | `python tools/release/verify_runtime.py` | **9 / 9 检查 PASS**（含 `wheel-build`、`wheel-install` 与独立导入 `installed_smoke.py`） |
| **评测台 WebUI 与前端协议单测** | `test_webui.py` + `node --test test_*.cjs` | **WebUI 12/12 + Node 18/18 通过**（另 `test_eval.py` 18 项非外部沙箱评分单测全通） |

---

## 四、打包扩展与多宿主通用接入矩阵

### 4.1 按需安装组合（`pyproject.toml`）

| 安装组合 | 命令示例 | 适用场景 |
|---|---|---|
| **核心与本地 SDK** | `pip install .` | 仅需 `PyYAML + pydantic + jsonschema`，嵌入 `Runtime` 或本地 `AgentGuard` SDK |
| **通用 MCP 连接器** | `pip install '.[connect]'` | 为 Claude Desktop / Code、Cursor、VS Code、OpenCode 等生成/运行标准 MCP 隔离连接 |
| **LangChain 宿主** | `pip install '.[langchain]'` | 通过 `LangChainHost` 接入 `langchain-core` 工具循环 |
| **跨语言 HTTP 网关** | `pip install '.[gateway]'` | 启动独立 HTTP 安全网关（`/api/sessions`），供 Go / TS / Rust / Java 等宿主调用 |
| **网关 + 统一工作台** | `pip install '.[gateway,workbench]'` | 一键拉起网关（8765）+ 任务服务（8766）+ 六视图审计与接入工作台（8502） |
| **OpenCode 原生插件** | `pip install '.[opencode]'` | 安装 OpenCode 原生 `F6` ON/OFF 热开关插件与双窗口同题对照器 |

### 4.2 四种通用接入深度 & 业务工具扩展

| 接入方式 | 适配对象 | 接管安全边界 | 入口与说明 |
|---|---|---|---|
| **① 完整宿主接入** | 自研 Python / LangChain Agent | **全链路**（模型输入、工具、RESULT 隔离、FINAL、恢复 ACK） | `HostAdapter` / `LangChainHost` / `PythonSDK` |
| **② HTTP 网关接入** | 任意语言外部 Agent | **全链路**（宿主按 `AGENTGUARD_HOST_TOKEN` 调用 `/api/sessions/...`） | `agentguard-gateway --factory ...` + `GatewayRuntime` |
| **③ 标准 MCP 连接** | Claude / Cursor / VS Code / OpenCode | **工具边界 + 显式 `guard_finalize`**（需关闭旁路原生工具） | `agentguard-connect init / check / bundle / export / doctor` |
| **④ OpenCode 原生插件** | OpenCode 1.19.4（原生参考实现） | **全链路 + 界面 `F6` 开关 + `/guard` 面板** | `agentguard-opencode install / launch` · [指南](docs/guide/OPENCODE_NATIVE.md) |

> **业务工具一键接入**：在 `application.json` 配置 `"tool_factory": "your_pkg.tools:registry"`（或借助 [MCPToolBackend](agentguard/adapters/mcp.py) 桥接远端 MCP），即可把内部数据库、工单、文件系统与第三方 API 纳入统一门禁。

---

## 五、现场演示建议与 Agent 选型对比

- **推荐展示方式（双 Agent 同题并排对照）**：
  1. **主场景 — 8510 隔离双组对照实演台**（`python3 benchmarks/opencode_safety/cli.py serve`）：同一模型与任务提示词，左侧 **OFF（直连执行）** 与右侧 **ON（AgentGuard 防护）** 并排实时运行，直观呈现文件快照、收件拦截、Guard 审查与恢复握手（支持一键切到真实历史记录防网络抖动）。
  2. **终端加分镜头 — 双窗口 OpenCode 实机对照**（`bash ../ai/bin/run_native_opencode_pair.sh`）：真实终端并排展示底部原生 **ON/OFF 开关（`F6` 热切换）** 与 `/guard` 审计面板。
- **演示 Agent 选型**：**首选 OpenCode**（仓库已实现 100% 全链路原生闭环 + `F6` 可视开关 + 65 例沙箱对照台，且开源可控、无闭源账号风控断连风险）；Claude Code / Cursor / VS Code 等则通过标准 MCP 连接器（`agentguard-connect`）覆盖工具调用与显式输出边界。

---

## 六、快速开始与仓库导航

### 6.1 安装与常用命令行

```bash
# 开发环境安装全部扩展
pip install -e ".[gateway,workbench,connect,opencode,dev]"

# 本地 CI 策略校验 / 回归门禁 / 离线日志扫描
agentguard check config/permission_baseline.yaml
agentguard test  config/permission_baseline.yaml
agentguard scan  logs/agent_actions.jsonl

# 运行全量测试与发布轮子校验
python -m pytest
python tools/release/verify_runtime.py
python tools/release/measure_runtime.py

# 启动独立隔离双组实演评测台 (8510) 或本地权能对照交互页 (8501)
python3 benchmarks/opencode_safety/cli.py serve
python -m streamlit run app.py
```

### 6.2 开发者两行集成示例

```python
# 方式 A：零云端依赖本地权能拦截（框架无关）
from agentguard import AgentGuard
safe_tools = AgentGuard(task=user_task).wrap_tools(my_tools)

# 方式 B：完整安全运行时（无工具 Guard + 三道门禁 + 原子许可 + 血缘恢复）
from agentguard import HostAdapter, build_runtime
```

### 6.3 仓库结构与文档索引

```text
AgentGuard/
├── agentguard/                  统一核心包
│   ├── core/                    契约(contracts)、端口(ports)、Schemas、编排(runtime/bootstrap/application)、io_utils
│   ├── policy/                  策略编译(compiler)、宿主上限校验(validator)、紧凑索引(compact)
│   ├── review/                  审查编排(orchestrator)、隔离服务(service/reviewers)、上下文邻域裁剪(context)
│   ├── execution/               原子单次许可(permits)、批调度(batch)、安全分发(executor)
│   ├── state/                   SQLite 事务库(store)、不可变版本库(artifacts)、血缘闭包(lineage)、进程锁(ownership)
│   ├── recovery/                恢复计划与 6 项宿主清空 ACK 握手(checkpoints)
│   ├── adapters/                HostAdapter / LangChainHost / PythonSDK / GatewayRuntime / MCP / OpenCode 插件
│   ├── gateway/                 跨语言 FastAPI 网关（/api/sessions）与操作员任务服务
│   ├── connect/                 通用连接器 CLI（init / profiles / check / bundle / export / doctor）
│   ├── workbench/               统一六视图工作台、操作员控制、测评嵌入与权能沙箱面板
│   └── local/                   本地确定性六层权能引擎（L0/L1/LT/L2/L3/L4 · sdk · cli）
├── config/                      基线策略 (permission_baseline.yaml) 与运行时样例 (runtime.example.json)
├── benchmarks/
│   ├── scenarios/               五类安全场景评测（none / local / dual / guarded）
│   └── opencode_safety/         Linux 隔离沙箱双组实测基准（65 例对照 + 8510 Web 实演台）
├── tests/                       分层测试集（local / contracts / runtime / review / host / integration / fixtures）
├── tools/release/               发布门禁、轮子安装冒烟与性能基准脚本
├── ui/app.py & app.py           统一工作台入口 (8502) & 本地权能交互演示页 (8501)
├── .github/workflows/ci.yml     GitHub Actions 自动回归与发布校验流水线
└── docs/                        完整设计、重构报告与接入文档
```

- **重构与性能报告**：[架构统一、性能优化与安全验证报告](docs/REFACTORING_REPORT.md) · [CHANGELOG](CHANGELOG.md)
- **架构与契约**：[统一架构总览](docs/guide/ARCHITECTURE.md) · [运行时接口文档](docs/guide/RUNTIME.md) · [架构提案](docs/ARCHITECTURE_PROPOSAL.md)
- **多宿主接入**：[接入初始化与检查](docs/guide/INTEGRATION_SETUP.md) · [通用 MCP 接入指南](docs/guide/AGENT_INTEGRATION.md) · [OpenCode 原生指南](docs/guide/OPENCODE_NATIVE.md) · [操作指南](docs/guide/OPERATIONS.md)
- **本地权能与 SDK**：[开发者 SDK 指南](docs/SDK.md) · [L0/LT 动态权能设计](docs/CAPABILITY.md) · [原理解析](docs/PRINCIPLE.md)
