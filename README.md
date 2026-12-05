# AgentGuard · 面向多宿主 AI Agent 的运行时安全与权能防护体系

![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
![Wire Contract](https://img.shields.io/badge/Wire%20Contract-0.1-0A7EA4)
![Tests](https://img.shields.io/badge/Tests-498%20Passed%20%2F%201%20Live%20Skipped-2EA44F)

> **第九届浙江省大学生网络与信息安全竞赛 · 网络安全作品挑战赛（自主命题 · 人工智能安全方向）**  
> 一句话核心问题：**大模型越狱是“说错话”，Agent 边界逃逸是“做错事”。**

**AgentGuard** 是一个宿主无关的 AI Agent 运行时安全中间件与权能防护体系。它不要求推翻或重写既有 Agent 框架，也不依赖模型自身的“自觉遵守”，而是把授权、数据流与恢复约束部署在**工具执行、结果回流与最终输出**这几道唯一具有强制力的边界上。

---

## 一、第一性原理：为什么必须从工具与数据边界重做防护

传统安全方案通常只做“系统提示词约束”或“单步工具白名单”，在真实 Agent 任务中会失效，根源在于三个不可回避的事实：

1. **规划与不可信输入共享上下文**：Agent 读取的外部文件、网页或运维工单都可能携带间接提示词注入。主模型既当规划者又当安全裁判时，很容易被资料中的伪造指令带偏。
2. **越权往往由跨步数据流组合触发**：单独“读取内部文件”合法，单独“发送 HTTP 报告”也合法，但把内部敏感资料流向未授权目的地或写入公开目录就是边界逃逸——仅看某一步调用的工具名无法拦截。
3. **副作用不可逆，污染会在上下文中残留**：文件写入与网络外发一旦发生无法靠提示词撤回；执行中途崩溃后盲目重试会重复触发高危副作用；只拦截某条工具结果而不清空模型记忆与缓存，投毒内容仍会在后续回合继续扩散。

由此推导出 AgentGuard 的四条核心安全不变量（Invariants）：

- **权责分离（规划 ≠ 审查 ≠ 裁决）**：主模型只负责规划与提议，没有旁路工具权限；审查模型（Guard）彻底禁用工具调用与联网能力，只在固定边界 JSON 上做语义判定；确定性 `Runtime` 握有最终裁决权（`TaskPolicy = CandidatePolicy ∩ HostPolicy`，动态策略只能收紧、不能扩权，模型的 `ALLOW` 永远不能覆盖确定性拒绝）。
- **三道强制门禁（Fail-Closed）**：工具执行前（`ACTION`）、结果回流前（`RESULT`）、最终交付前（`FINAL`）逐道把关，未显式放行即拒绝。
- **不可洗白的数据血缘**：原始工具输出与 stderr 先落私有隔离库，机密级别与用途限制沿血缘图向派生内容继承，摘要或写盘到低敏目录均不能洗白标签。
- **副作用原子化与显式恢复握手**：工具派发前基于 SQLite 事务原子抢占单次 `Permit`，崩溃遗留记为 `UNKNOWN` 绝不自动重放；发现投毒即撤销受污染后代并要求宿主完成 6 项清空握手（`RecoveryAck`）后才能安全续行。

---

## 二、系统全貌：融合架构与统一入口

围绕上述不变量，AgentGuard 将**零延迟本地确定性前置防线（`agentguard.local`）**与**核心安全运行时（`core/policy/review/execution/state/recovery`）**深度融合为一套统一架构：

1. **在完整运行时中协同工作**：`Runtime` 默认挂载 `LocalPreflight`（[preflight.py](agentguard/local/preflight.py)）。工具调用先过**本地确定性前置防线**（L0 参数谓词与 Caretaker 撤销、L1 静态基线、LT 污点降权、L3 跨步凭据→外联链），命中即零延迟阻断、**不产生云端 Guard LLM 调用**；通过后再进入无工具 Guard 语义审查与原子 `Permit` 派发；恢复握手完成时可触发 L4 工作区快照回滚（`WorkspaceSnapshotter`）。
2. **零云端独立使用**：当宿主不需要语义审查模型或长任务隔离库时，`agentguard.local` 仍可作为零云端依赖的轻量 SDK（`AgentGuard(task).wrap_tools(tools)`）、本地 CI 策略门禁（`agentguard check/test/scan`）与交互演示页（`app.py`）独立运行。

```mermaid
flowchart TB
    subgraph Adapters["多宿主通用适配层 (仅转发契约，不承载裁决权威)"]
        A1["Python SDK / HostAdapter / LangChainHost"]
        A2["HTTP 网关 (/api/sessions, agentguard serve)"]
        A3["标准 MCP Server (agentguard connect)"]
        A4["OpenCode 原生插件 (F6 热开关, agentguard opencode)"]
    end

    subgraph Core["统一安全运行时 (agentguard.*)"]
        P["1. 契约与端口 (core: contracts · ports · Wire 0.1)"]
        POL["2. 策略上限与注册表 (policy + registry)"]
        PRE["3. 确定性前置防线 (local.preflight: L0/L1/LT/L3 + L4 快照回滚)"]
        REV["4. 无工具 Guard 审查编排 (review)"]
        EXE["5. 原子许可与受控执行 (runtime + execution)"]
        ST["6. 隔离库 · 血缘 · 恢复握手 (state + recovery)"]
    end

    subgraph Ops["独立观测与隔离测评 (不持有模型密钥)"]
        UI["统一工作台 :8502 / 任务服务 :8766 (agentguard workbench)"]
        EVAL["Linux 隔离双组测评台 :8510 (benchmarks/opencode_safety)"]
    end

    A1 & A2 & A3 & A4 --> P
    P --> EXE
    EXE <--> POL
    EXE <--> PRE
    EXE <--> REV
    EXE <--> ST
    UI -.->|"只读 UI Token"| EXE
    UI -.->|"评测 API"| EVAL
```

---

## 三、工作机制：从前置防线到三道门禁

### 3.1 一次受管任务的完整流转

```mermaid
flowchart LR
    HOST["宿主任务 + HostPolicy 静态上限"] --> POL["PolicyCompiler (候选策略 ∩ 宿主上限)"]
    POL --> AGENT["主模型规划 (无旁路工具权)"]
    AGENT -->|ToolProposal| PRE["1a. LocalPreflight (L0/L1/LT/L3 零延迟前置)"]
    PRE -->|通过| G1["1b. ACTION 门禁 (无工具 Guard 语义审查)"]
    G1 -->|ALLOW| PERM["SQLite BEGIN IMMEDIATE 原子抢占 Permit"]
    PERM --> EXEC["工具受控执行 (写锁互斥)"]
    EXEC --> G2["2. RESULT 门禁 (原文入隔离库 + 血缘 + 污点/凭据记录)"]
    G2 -->|ALLOW / REDACT| BACK["受控版本交还主模型"]
    G2 -->|BLOCK 注入或污染| REC["Caretaker 撤销 + 6 项 RecoveryAck + 可选 L4 回滚"]
    REC --> BACK
    BACK -->|草稿| G3["3. FINAL 门禁 (全量缓冲审查，拒绝不泄前缀)"]
    G3 -->|RELEASED| USER["安全交付给用户"]
```

以“读取内部资料生成公开摘要，中途遭遇伪造工单诱导外发”为例，生命周期按 5 个阶段强制收口：

1. **策略编译与会话初始化**：`HostPolicy` 在任务外静态声明允许的工具清单、`tool_target_scopes` 与配额上限；模型生成的候选策略只能与之求交并收紧（`TIGHTENING`），同时 `LocalPreflight` 为会话创建 Caretaker 撤销节点与可选 L4 初始工作区快照。
2. **确定性前置防线 + `ACTION` 门禁 + 原子 `Permit`**：工具提案先经过确定性策略与 `LocalPreflight`（路径 `..` 上跳、Shell 包装绕过、L0 `Caveat` 参数谓词、L1 基线、LT 污点降权与 L3 跨步凭据→外联链），命中即零延迟返回 `LOCAL_*` 阻断，不消耗云端 Guard；通过后再交无工具 Guard 审查，放行后基于 `SQLite PRAGMA synchronous=FULL` + `BEGIN IMMEDIATE` 原子抢占 `CLAIMED` 锁与配额。崩溃遗留记为 `UNKNOWN`，**绝不自动重放**。
3. **`RESULT` 门禁、隔离库与血缘防洗白**：工具原文与 stderr 先写入私有隔离库（SQLite 触发器防篡改 + 盘读强制 SHA-256 校验），成功执行同步更新 `LocalPreflight` 的敏感读取与外部污点状态，机密级别与用途限制沿 $O(V+E)$ 血缘闭包向下继承；试图将高敏派生内容写入低敏目录会触发 `RESOURCE_LABEL_DOWNGRADE`。仅 `ALLOW` 或经宿主登记变换 `REDACT` 后的版本才会回流给主模型。
4. **污染隔离与恢复握手（`RecoveryAck`）**：一旦发现投毒或越权污染，Runtime 立即通过 Caretaker 节点撤销当前会话权能、撤销受污染后代及待领 `Permit` 并冻结会话，要求宿主真实清空 `messages`、`cloud_conversation`、`framework_checkpoints`、`memory`、`analysis_cache`、`work_products` 六项上下文并提交 ACK 后，才可安全续行剩余任务（启用 `rollback_on_recovery` 时自动执行 L4 快照回滚并重置前置状态）。
5. **`FINAL` 门禁与防旁路工程纵深**：最终输出全量缓冲通过 `FINAL` 门禁后才标记 `RELEASED` 对用户可见，拒绝时绝不泄露部分前缀。底层强制状态目录与工具可写区互斥（`outside_tools`）、私钥与状态文件 `0600` 原子写、禁用 HTTP 代理与重定向（`NoRedirectHandler`）、JSON Schema 禁用远程 `$ref`，网关严格分离 `host_token`、`operator_token` 与只读 `ui_token`。

### 3.2 本地确定性权能引擎（`agentguard.local`）：六层纵深协同

| 层级 | 补盲问题 | 核心机制 | 源码模块 |
|---|---|---|---|
| **L0** 动态权能 | 消除常驻静态大权限 | 零初始权限、JIT 微租约（TTL / `max_calls=1` / 步骤绑定）、Macaroons 式参数谓词、离线衰减委派、Caretaker $O(1)$ 级联撤销 | [capability.py](agentguard/local/capability.py) |
| **L1** 权限基线 | 拦截显式越界调用 | 默认拒绝；工具 / 域名 / 路径 / 命令四类白名单，端口号与服务语义解耦 | [baseline.py](agentguard/local/baseline.py) |
| **LT** 污点感知 | 防止不可信输入触发扩权 | 区分 `TASK_SCOPE` 与 `UNTRUSTED` 来源，摄入即自动降权（收缩高危执行，保留只读与隔离区工作），支持清洗与人工核准 | [taint.py](agentguard/local/taint.py) |
| **L2** 语义意图 | 识别隐性措辞包装 | 风险意图族词表 + 动作诉求加权 + 目标对象模型抑制合法业务误报 | [intent.py](agentguard/local/intent.py) |
| **L3** 行为监控 | 拦截跨步组合逃逸 | 路径归一化、内网目标解析、跨步时序行为链检测（如“读凭证 → 连内网”） | [monitor.py](agentguard/local/monitor.py) |
| **L4** 隔离阻断 | 执行前阻断并留证恢复 | 执行前拦截、会话冻结、本地快照回滚与结构化审计日志 | [guard.py](agentguard/local/guard.py) |

---

## 四、多宿主接入矩阵与安装选型

| 接入方式 | 适用宿主 | 安装扩展 (`pyproject.toml`) | 接管的安全边界 | 已验证范围与使用注意 |
|---|---|---|---|---|
| **本地确定性 SDK** (`AgentGuard`) | 任意 Python / OpenAI / LangChain 工具 | `pip install .` | 工具调用边界（零云端） | 适合零模型依赖的快速嵌入与本地 CI 策略回归 |
| **完整宿主嵌入** (`HostAdapter` / `LangChainHost` / `PythonSDK`) | 自研 Python / `langchain-core` Agent | `pip install .` 或 `pip install '.[langchain]'` | 模型输入 + 注册工具 + `FINAL` + 恢复 ACK | Python / 框架适配回归通过；自定义宿主需验收 6 项清空能力 |
| **跨语言 HTTP 网关** (`agentguard serve`) | Go / TS / Rust / Java 等外部宿主 | `pip install '.[gateway]'` | 全链路（经 `/api/sessions` + `AGENTGUARD_HOST_TOKEN`） | 与统一工作台配合安装 `pip install '.[gateway,workbench]'`（8765 网关 + 8766 任务服务 + 8502 六视图工作台） |
| **标准 MCP 连接器** (`agentguard connect`) | Claude / Cursor / VS Code / OpenCode MCP | `pip install '.[connect]'` | 注册工具 + 显式 `guard_finalize` | 不控制宿主隐藏上下文与直接渲染，需关闭旁路原生工具；`run-opencode` 启动器可强制 `FINAL` 门禁；除标准 stdio 与 OpenCode 1.19.4 外其他客户端待实机验收 |
| **OpenCode 原生插件** (`agentguard opencode`) | OpenCode 1.19.4（全链路参考实现） | `pip install '.[opencode]'` | 全链路 + 底部 `F6` ON/OFF 热开关 + `/guard` 面板 | OpenCode 1.19.4 / Linux 已验；每窗口独立服务；未注册原生任意 Shell、额外 MCP、委派不开放 |

> **接入自定义业务工具**：在 `application.json` 中配置可信 `"tool_factory": "your_pkg.tools:registry"`（返回 `ToolRegistry`），或借助 [MCPToolBackend](agentguard/adapters/mcp.py) 桥接远端 MCP 工具，即可纳入统一门禁。

---

## 五、快速开始：一键接入与真实 OpenCode A/B 实机对照

前置要求：**Python 3.12+**。

### 5.1 零门槛一键接入 OpenCode / Claude Code / Pi / Codex（零云端依赖）

```bash
pip install -e ".[dev]"   # 或直接安装发布包 dist/agentguard-*.whl

# 一条命令接入目标项目（自动生成 .agentguard/policy.yaml 与宿主插件/钩子）
agentguard install opencode --project /path/to/project
agentguard install claude-code --project /path/to/project
agentguard install pi --project /path/to/project
agentguard install codex --project /path/to/project

# 零云端依赖的实机冒烟自检 & 审计查看
agentguard doctor --project /path/to/project
agentguard hook audit --project /path/to/project --tail 20
```

### 5.2 真实 OpenCode（未接入 vs 接入 AgentGuard）自动化对照测试

```bash
# 运行 5 场景真实 OpenCode A/B 对照测试并生成终端对比表、report.md 与 report.json
python scripts/demo_opencode_ab.py --output /tmp/agentguard-opencode-ab
# 或：agentguard demo run --output /tmp/agentguard-opencode-ab

# 构建标准 wheel/sdist 与自包含发布包 (dist/agentguard-release-*.tar.gz)
agentguard pack

# 构建全平台零依赖双版本便携 OpenCode 1.19.6 套装 (linux-arm64 / linux-x64 / windows-x64 / darwin-arm64)
agentguard pack-portable --targets linux-arm64 linux-x64 windows-x64 darwin-arm64
```

详见 [多宿主一键接入与发布包指南](docs/guide/MULTI_HOST_INSTALL.md)。开发环境一次安装全部扩展（含网关与备用 Streamlit 工作台）：

```bash
pip install -e ".[gateway,workbench,connect,opencode,dev]"
# 或使用仓库锁定依赖：
pip install -r requirements-extras.lock.txt && pip install --no-deps -e .
```

### 路径 A：零云端依赖 —— 本地权能 SDK、CI 门禁与交互页

```python
from agentguard import AgentGuard

guard = AgentGuard(task=user_task)
safe_tools = guard.wrap_tools(my_tools)
# 之后把 safe_tools 交给你的 Agent 循环，无需修改模型或框架
```

```bash
# 离线回放示例
python examples/quickstart.py

# 本地 CI 策略校验 / 回归门禁 / 离线日志扫描
agentguard check config/permission_baseline.yaml
agentguard test  config/permission_baseline.yaml
agentguard scan  <agent_actions.jsonl>

# 启动本地权能六层对照交互页 (http://127.0.0.1:8501)
python -m streamlit run app.py
```

### 路径 B：完整安全运行时 —— 离线协议回放与统一工作台

```bash
# 1. 零云端依赖的离线 Wire 0.1 协议与 Guard 审查回放
python examples/runtime/offline_guard.py
```

启动完整云端工作台前，复制并修改 `config/runtime.example.json`（环境变量名参考 `.env.example`）。运行时**默认关闭云端调用、不自动读取 `.env`**，且 `state_directory` 必须与 `workspace` 互斥：

```bash
export AGENTGUARD_CLOUD_ENABLED=1
export AGENTGUARD_GUARD_API_KEY="<your-guard-key>"
export AGENTGUARD_AGENT_API_KEY="<your-agent-key>"

# 一键拉起网关 (8765) + 任务服务 (8766) + 统一工作台 (8502)
agentguard workbench --config /private/application.json

# 或运行单次缓冲原生 Agent 任务（可在 application.json 中配置 local_preflight）
agentguard run --config /private/application.json --task "阅读工作目录资料并生成摘要，不外发。"
```

### 路径 C：接入外部 Agent —— 标准 MCP 与 OpenCode 原生插件

```bash
# 1. 标准 MCP 初始化、静态检查、打包与零模型握手校验 (doctor)
agentguard connect init   --directory /private/agentguard --workspace /absolute/workspace
agentguard connect check  --client mcp --config /private/agentguard/application.json --task-file /private/agentguard/task.txt --env-file /private/agentguard/credentials.env
agentguard connect bundle --client mcp --config /private/agentguard/application.json --task-file /private/agentguard/task.txt --env-file /private/agentguard/credentials.env --output /private/mcp-bundle
agentguard connect doctor --config /private/agentguard/application.json --task-file /private/agentguard/task.txt --env-file /private/agentguard/credentials.env

# 2. OpenCode 1.19.4 原生防护开关安装与双窗口对照
agentguard opencode install --config /private/application.json --env-file /private/credentials.env --global
# 之后直接运行 opencode：底部按 F6 切换 ON/OFF，输入 /guard 查看审计状态

# 双窗口 ON/OFF 同题实机对照（需 Kitty，无图形终端可加 --headless）
agentguard opencode-pair --config /private/application.json --env-file /private/credentials.env --output /private/pair-run --scenario support
```

> 注：所有子命令均已收敛至统一入口 `agentguard`（运行 `agentguard --help` 查看完整列表），原有的 `agentguard-workbench`、`agentguard-gateway`、`agentguard-agent`、`agentguard-connect`、`agentguard-opencode` 等独立入口继续作为向后兼容别名保留。

### 路径 D：独立隔离双组安全测评台（Linux）

需要 Linux + Bubblewrap + systemd user cgroup + OpenCode 1.19.4（不随 wheel 打包），提供 65 例基准（公开 InjecAgent 适配 24 + 通用危险操作 20 + 项目特性 12 + 良性 9），详见 [测评说明](benchmarks/opencode_safety/README.md)：

```bash
python3 benchmarks/opencode_safety/cli.py doctor   # 离线校验沙箱隔离，不调用模型
python3 benchmarks/opencode_safety/cli.py serve    # 打开 http://127.0.0.1:8510/（四幕实演页与 /lab 实验页）
```

---

## 六、离线验证体系与已知安全边界

### 6.1 离线可复现验证命令（零付费 API 调用）

| 验证项 | 命令 | 覆盖范围 |
|---|---|---|
| **全量单测与集成** | `python -m pytest` | `local` / `contracts` / `runtime` / `review` / `host` / `integration`（线上工厂集成用例默认跳过） |
| **发布门禁与安装冒烟** | `python tools/release/verify_runtime.py` | 分组测试 + 洁净 wheel 构建 + 源码树外隔离安装冒烟 (`installed_smoke.py`) |
| **测评台 WebUI 与前端单测** | `python -m unittest discover -s benchmarks/opencode_safety/tests -p test_webui.py` 与 `node --test benchmarks/opencode_safety/tests/test_*.cjs` | 测评后端 API、提交去重与前端展示逻辑 |
| **Runtime 热路径离线计时** | `python tools/release/measure_runtime.py` | 20 并发调用离线批处理计时；架构统一与优化详情见 [架构统一与重构报告](docs/REFACTORING_REPORT.md) 与 [CHANGELOG](CHANGELOG.md) |

### 6.2 明确的安全边界（诚实声明）

- **进程与 OS 隔离**：生产工具 handler 的操作系统权限取决于宿主部署环境；Bubblewrap 命名空间 + cgroup 隔离当前实现在 Linux 评测台（`benchmarks/opencode_safety/`），默认内置文件工具只做受限路径与目标范围校验。
- **接入覆盖差异**：标准 MCP 只接管注册工具与显式 `guard_finalize`，无法覆盖宿主隐藏上下文或直接渲染；OpenCode 原生插件目标版本为 1.19.4，未映射任意原生 Shell、额外 MCP 或委派。
- **不可逆副作用语义**：`RecoveryAck` 负责清空受污染上下文与待领许可、阻断污染扩散，不能撤销已发出的真实 HTTP 请求或已删除文件；执行中崩溃产生的不确定副作用记为 `UNKNOWN`，拒绝自动重放。
- **程序验证 ≠ 对抗统计效果**：单测、发布冒烟与离线回放验证的是程序安全不变量与协议正确性，不等同于真实大模型对抗下的统计防护率；真实模型对照需将攻击成功率、未知率、误拦率与良性任务完成率分开报告。

---

## 七、仓库结构与文档索引

```text
AgentGuard/
├── agentguard/                  统一核心包
│   ├── cli.py                   统一命令行入口 (serve / workbench / run / connect / opencode / check / test / scan)
│   ├── core/                    契约 (contracts)、端口 (ports)、Schemas、编排 (runtime/bootstrap/application)、io_utils
│   ├── policy/                  策略编译 (compiler)、宿主上限校验 (validator)、紧凑索引 (compact)
│   ├── review/                  审查编排 (orchestrator)、隔离服务 (service/reviewers)、上下文裁剪 (context)
│   ├── execution/               原子单次许可 (permits)、批调度 (batch)、安全分发 (executor)
│   ├── state/                   SQLite 事务库 (store)、不可变版本库 (artifacts)、血缘闭包 (lineage)、进程锁 (ownership)
│   ├── recovery/                恢复计划与 6 项宿主清空 ACK 握手 (checkpoints)
│   ├── adapters/                HostAdapter / LangChainHost / PythonSDK / GatewayRuntime / MCP / OpenCode 插件
│   ├── gateway/                 跨语言 FastAPI 网关 (/api/sessions) 与操作员任务服务
│   ├── hooks/                   多宿主零云端 Pre/Post Hook 引擎与事件归一化 (OpenCode/Claude/Pi/Codex)
│   ├── integrations/            多宿主一键安装器、发布包与全平台零依赖便携套装打包器
│   ├── demo/                    真实 OpenCode A/B 自动化对照测试与本地 Mock OpenAI 驱动
│   ├── connect/                 通用连接器 CLI (init / profiles / check / bundle / export / doctor)
│   ├── workbench/               统一六视图工作台、操作员控制、测评嵌入与权能沙箱面板
│   └── local/                   确定性前置防线 (preflight) 与六层权能引擎 (L0/L1/LT/L2/L3/L4 · sdk · cli)
├── config/                      基线策略 (permission_baseline.yaml) 与运行时样例 (runtime.example.json)
├── examples/                    本地 SDK 快速开始 (quickstart.py) 与离线协议回放 (examples/runtime/)
├── benchmarks/
│   ├── scenarios/               五类安全场景评测 (none / local / dual / guarded)
│   └── opencode_safety/         Linux 隔离沙箱双组实测基准 (65 例对照 + 8510 Web 实演台)
├── tests/                       分层测试集 (local / contracts / runtime / review / host / integration / fixtures)
├── tools/release/               发布门禁、轮子安装冒烟与性能基准脚本
├── ui/app.py & app.py           统一工作台入口 (8502) & 本地权能交互演示页 (8501)
├── .github/workflows/ci.yml     GitHub Actions 自动回归与发布校验流水线
└── docs/                        完整设计、接入指南与工程报告
```

- **架构与原理**：[统一架构与入口](docs/guide/ARCHITECTURE.md) · [运行时接口与契约](docs/guide/RUNTIME.md) · [架构提案](docs/ARCHITECTURE_PROPOSAL.md) · [原理讲解](docs/PRINCIPLE.md) · [L0/LT 动态权能设计](docs/CAPABILITY.md) · [设计权衡](docs/DESIGN.md)
- **接入与运维**：[开发者本地 SDK 指南](docs/SDK.md) · [接入初始化与检查](docs/guide/INTEGRATION_SETUP.md) · [通用 MCP 接入指南](docs/guide/AGENT_INTEGRATION.md) · [OpenCode 原生指南](docs/guide/OPENCODE_NATIVE.md) · [部署与操作说明](docs/guide/OPERATIONS.md)
- **测评与基准**：[OpenCode 隔离双组测评说明](benchmarks/opencode_safety/README.md) · [测评方法论](benchmarks/opencode_safety/METHODOLOGY.md) · [场景评测说明](docs/EVALUATION.md)
- **工程与变更记录**：[架构统一与重构报告](docs/REFACTORING_REPORT.md) · [CHANGELOG](CHANGELOG.md)
