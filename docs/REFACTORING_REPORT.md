# AgentGuard 架构统一、性能优化与安全验证报告

下文表格保留重构当时的结果。各宿主的原生权限及本项目的适用范围已在 2026-12-02 重新核对。[原生防护对照](COMPETITIVE_EDGE.md)

> **分支定位**：`refactor/unified-architecture`（基于 `ebbc29a`）  
> **核心目标**：在不牺牲任何一项安全不变量的前提下，完成**核心热路径性能优化与工程解耦**、**去除 `v1`/`v2`/`legacy` 阶段割裂命名**，并将项目明确重构为**宿主无关的通用 AI Agent 运行时安全底座 + 可插拔多宿主适配（OpenCode 作为原生全链路参考实现）**。

---

## 一、总体架构图与核心安全链路

### 1.1 系统总体分层架构（宿主无关核心 + 多宿主适配）

```mermaid
flowchart TB
    subgraph Adapters["多宿主通用适配层 (adapters / gateway / connect / workbench)"]
        A1["Python SDK / HostAdapter<br/>自研 Agent 全链路嵌入"]
        A2["LangChainHost<br/>LangChain 框架适配"]
        A3["HTTP Gateway (/api/sessions)<br/>Go / TS / Rust / Java 跨语言宿主"]
        A4["标准 MCP Server (agentguard-connect)<br/>Claude / Cursor / VS Code / 任意 MCP 客户端"]
        A5["OpenCode 原生插件 (F6 热开关)<br/>开放生态全链路原生参考实现"]
    end

    subgraph Core["AgentGuard 核心安全运行时 (agentguard.core / policy / review / execution / state / recovery)"]
        P["1. 契约与接口层<br/>contracts.py · ports.py · schemas (Wire 0.1)"]
        POL["2. 策略上限与注册表<br/>policy/ (compiler / validator / engine) + registry.py"]
        REV["3. 无工具 Guard 审查编排<br/>review/ (orchestrator / context / reviewers / boundary)"]
        EXE["4. 原子执行控制层<br/>runtime.py + execution/ (permits / executor / batch)"]
        ST["5. 隔离库 · 血缘 · 恢复<br/>state/ (store / artifacts / lineage / ownership) + recovery/"]
        IO["6. 基础安全设施<br/>io_utils.py (0600原子写) · services.py (NoRedirect) · common.py"]
    end

    subgraph Local["本地确定性权能引擎 (agentguard.local，零云端依赖)"]
        L0["L0 JIT 微租约 + 参数谓词 + Caretaker 级联撤销"]
        L1["L1 权限基线 + LT 污点动态降权"]
        L2["L2 语义意图 + L3 行为时序 + L4 隔离回滚"]
    end

    subgraph Ops["独立观测与评测 (不持模型密钥与 Host Write Token)"]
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

### 1.2 单次任务全链路安全门禁（三角色权责分离）

```mermaid
flowchart LR
    T["可信宿主任务 + HostPolicy 静态上限"] --> PC["PolicyCompiler<br/>候选策略 ∩ 宿主上限"]
    PC --> M["主模型规划 (无旁路工具权限)"]
    M -->|ToolProposal| G1["1. ACTION 门禁<br/>确定性策略校验 + 无工具 Guard 审查"]
    G1 -->|通过| PRM["SQLite BEGIN IMMEDIATE<br/>签发并抢占原子单次 Permit"]
    PRM --> TOOL["真实工具执行 + 共享写互斥锁"]
    TOOL --> QUAR["2. RESULT 门禁<br/>原文进私有隔离版本库 + 血缘继承"]
    QUAR -->|ALLOW / REDACT| M2["受控版本交还主模型"]
    QUAR -->|BLOCK 注入/越权| REC["污染隔离 + Recovery ACK<br/>6 项宿主上下文清空握手"]
    REC --> M2
    M2 -->|草稿| G3["3. FINAL 门禁<br/>全量缓冲审查，拦截不泄前缀"]
    G3 -->|RELEASED| USER["安全输出给用户"]
```

---

## 二、第一阶段：工程解耦与核心热路径性能优化

在不改变 Wire `0.1` 协议及任何安全控制面的前提下，对内部热路径与耦合代码实施以下系统性改造：

### 2.1 公共安全 I/O 与无重定向 HTTP 复用
- 新增 [io_utils.py](../agentguard/core/io_utils.py)：统一提供 `private_write`（`0700` 父目录 + `0600` 临时文件 + `fsync` + 原子替换）、`load_environment`、`outside_tools`、`default_use_for_effects` 与 `terminate_process_group`，消除各适配器重复实现的隐患。
- 在 [services.py](../agentguard/core/services.py) 统一提供 `NoRedirectHandler`、`build_no_redirect_opener()` 与 `http_request_json()`，供 `review/clients.py`、`core/application.py`、`workbench/launch.py`、`workbench/console.py` 与 `adapters/opencode/` 复用。

### 2.2 存储、血缘图、注册表与热路径复杂度优化
- [state/store.py](../agentguard/state/store.py)：新增 `get_raw()`、`get_model()`、`all_raw()`、`all_models()`、`event_count()`、`list_sessions_raw()`。`get_model()` 直接将数据库 JSON 交由 `Wire.model_validate_json()` 解析（仍完整执行 `strict_loads`、禁止重复键、禁止 `NaN`/`Inf` 与严格 UTC 校验），消除 `JSON → dict → canonical → JSON → strict_loads` 双重往返；`events()` 与 `edges()` 支持复用外部只读连接 `conn`。
- [state/lineage.py](../agentguard/state/lineage.py)：`Lineage.closure()` 从 `while changed` 的 $O(V \cdot E)$ 固定点遍历重构为基于邻接表与 `deque` 的 **$O(V + E)$ BFS 图遍历**，计算语义完全等价，并支持传入预加载边集或共享连接。
- [state/artifacts.py](../agentguard/state/artifacts.py)：`read()` 支持复用已查出的 `meta` 并在单连接内校验证据状态；**修复 `resolve_ref()` 原本在写事务内另开只读连接的一致性隐患**；新增 `list_with_status()` 与 `list_versions_with_status()` 消除网关 N+1 查询。
- [core/registry.py](../agentguard/core/registry.py)：`ToolRegistry` 在注册阶段预编译并缓存 `Draft202012Validator`（仍绑定禁止远程 `$ref` 的本地 Registry）；`Catalog` 预计算已解析路径根目录与规范化 endpoint 映射表（$O(1)$ 查找）。
- [policy/engine.py](../agentguard/policy/engine.py)：`action()` 与 `model()` 支持复用单次构造的 `Catalog` 实例。
- [review/context.py](../agentguard/review/context.py)：在 `ContextBuilder.build()` 中预计算 evidence 标识与血缘边标识对，避免贪心预算裁剪循环内重复字典校验。

### 2.3 长模块与长函数按职责拆清
- 新增 [review/orchestrator.py](../agentguard/review/orchestrator.py)：抽离 `safe_code`、`build_review_material`（单只读连接加载历史产物、复用单 `Catalog` 与预加载血缘图）、`validate_review_decision`、`run_inspection`、`extract_decision_risks`。
- [core/runtime.py](../agentguard/core/runtime.py)：精简为会话/执行状态机协调层，将 `_execute_call()` 拆分为 `_replay_claimed_call`、`_bind_action_inputs`、`_materialize_tool_args`、`_dispatch_tool_call`、`_quarantine_and_review_result`，消除重复 `action_facts()` 调用与循环内重复查库。
- [gateway/app.py](../agentguard/gateway/app.py)：消除会话列表、指标、产物列表与版本对照 4 个只读端点的 N+1 查询。
- [adapters/opencode/cli.py](../agentguard/adapters/opencode/cli.py)、[adapters/opencode/host.py](../agentguard/adapters/opencode/host.py)、[adapters/host.py](../agentguard/adapters/host.py)、[workbench/console.py](../agentguard/workbench/console.py)、[benchmarks/opencode_safety/worker.py](../benchmarks/opencode_safety/worker.py) 与 [benchmarks/opencode_safety/webui.py](../benchmarks/opencode_safety/webui.py)：按生命周期拆分为单一职责小函数并消除重复配置构建逻辑。

---

## 三、第二阶段：架构去阶段化与命名统一对照表

消除原仓库中仿佛将同一系统割裂为两个阶段的 `v1`/`v2`/`legacy` 命名，统一为清晰的模块边界：

| 维度 | 统一前 | 统一后 |
|---|---|---|
| 核心运行时 | `agentguard/v2/{contracts,ports,common,runtime,bootstrap,application,registry,schema,services}.py` + `schemas/` | [agentguard/core/](../agentguard/core/__init__.py) + `core/io_utils.py` + `core/schemas/` |
| 安全核心子系统 | `agentguard/v2/{policy,review,execution,state,recovery}/` | 提升为顶层包 [policy/](../agentguard/policy/compiler.py)、[review/](../agentguard/review/orchestrator.py)、[execution/](../agentguard/execution/permits.py)、[state/](../agentguard/state/store.py)、[recovery/](../agentguard/recovery/checkpoints.py) |
| 多宿主与 OpenCode 适配 | `agentguard/v2/adapters/*` + `agentguard/v2/opencode*` + `opencode_plugin/` | [agentguard/adapters/](../agentguard/adapters/host.py) + [adapters/opencode/](../agentguard/adapters/opencode/__init__.py) (`cli`, `host`, `demo`, `pair`, `plugin/`) |
| 网关与连接器 | `agentguard/v2/{gateway/*,jobs.py}` / `agentguard/v2/{connect,integration}.py` | [agentguard/gateway/](../agentguard/gateway/app.py) (`app`, `cli`, `jobs`) / [agentguard/connect/](../agentguard/connect/__init__.py) (`cli`, `profiles`) |
| 统一工作台 | `agentguard/v2/{console,workbench,operator_console,evaluation_console,launch}.py`、`ui/v2/app.py` | [agentguard/workbench/](../agentguard/workbench/__init__.py) (`console`, `pages`, `operator`, `evaluation`, `launch`)、[ui/app.py](../ui/app.py) |
| 本地权能引擎 | 散落在 `agentguard/*.py`（与 `v2` 混居） | 收口至 [agentguard/local/](../agentguard/local/__init__.py)（并在包根 [agentguard/__init__.py](../agentguard/__init__.py) 统一导出核心与本地 SDK API） |
| HTTP 路由 | `/v2/sessions`、`/v2/openapi.json` | `/api/sessions`、`/api/openapi.json` |
| 环境变量 | `AGENTGUARD_V2_*`、`AGENTGUARD_LEGACY_URL` | `AGENTGUARD_*`、`AGENTGUARD_LOCAL_UI_URL`（[`.env.example`](../.env.example)） |
| CLI 入口 | `agentguard-v2`、`agentguard-v2-{workbench,console,agent,connect,opencode,opencode-pair}` | `agentguard`、`agentguard-{gateway,agent,console,workbench,connect,opencode,opencode-pair}` |
| 配置与外围目录 | `config/v2.example.json`、`examples/v2/`、`tools/v2/`、`benchmarks/v2/`、`tests/v2/`、`start_v2.ps1` | `config/runtime.example.json`、`examples/runtime/`、`tools/release/`、`benchmarks/scenarios/`（变体 `none/local/dual/guarded`）、`tests/{local,contracts,runtime,review,host,integration,fixtures}/`、`start_workbench.ps1` |

---

## 四、量化性能对比与全量回归验证

### 4.1 离线 Runtime 20 并发调用基准（`tools/release/measure_runtime.py`）

测试条件：同台机器（Linux ARM64 / Python 3.12.15），离线确定性夹具驱动**同一个生产 `Runtime` 与完整 SQLite + SHA-256 + Permit + Lineage 链路**，每轮运行 20 并发工具调用，共统计 185 次 SQLite 事务：

| 指标 | 重构前基线 | 性能优化后（阶段一） | 架构统一后复测（阶段二） | 相对基线变化 |
|---|---:|---:|---:|---|
| `batch_seconds`（20 并发调用总耗时） | `3.344 s` | `1.239 s` | **`1.313 s`** | **提速 2.55x ~ 2.70x（耗时减少 >60%）** |
| `transaction_body.median_ms`（事务体内中位耗时） | `1.732 ms` | `1.306 ms` | **`1.401 ms`** | **降低 19.1% ~ 24.6%** |
| `transaction_body.p95_ms`（P95 耗时） | `7.715 ms` | `5.407 ms` | **`5.759 ms`** | **降低 25.4% ~ 29.9%** |
| `transaction_body.max_ms`（最大长尾耗时） | `67.674 ms` | `19.959 ms` | **`14.792 ms`** | **降低 70.5% ~ 78.1%** |
| `transaction_acquisition.median_ms`（锁等待中位数） | — | — | **`0.195 ms`** | P95 `0.411 ms`，max `1.157 ms` |

### 4.2 全量测试与发布验收结果

1. **全量 pytest 套件**（`python -m pytest`）：**472 项测试全部通过安全基线（471 passed, 1 skipped, 0 failed）**，唯一 1 项 skip 为显式配置线上环境变量 `AGENTGUARD_B_INTEGRATION_FACTORY` 才运行的云端联合用例：
   - `local`（[tests/local/](../tests/local/test_capability.py)）：**141 passed**（L0 动态权能 / LT 污点 / L1-L4 防护 / SDK & CLI / Stage-1 加固）
   - `contracts-runtime`（`tests/contracts` + `tests/runtime`）：**90 passed**（Wire `0.1` 严格契约 / Permit 原子消费 / 血缘标签 / 目标范围 / 故障恢复）
   - `guard-host`（`tests/review` + `tests/host`）：**124 passed**（无工具 Guard 边界 / 上下文裁剪 / 紧凑策略 / 无重定向 HTTP / 假替身隔离）
   - `integration`（`tests/integration`）：**116 passed, 1 skipped**（网关路由 / MCP / LangChain / OpenCode 原生控制器 / 崩溃 `UNKNOWN` 不重放 / 统一工作台）
2. **发布校验与洁净 Wheel 安装冒烟**（[verify_runtime.py](../tools/release/verify_runtime.py)）：
   - `git-head`、`git-status`、`local`、`contracts-runtime`、`guard-host`、`integration`、`wheel-build`、`wheel-install`、`installed-smoke` 全部 **PASS**（`"success": true`），证明打包生成的纯 Python wheel 能脱离源码树独立导入运行，且完整包含 `core/schemas/*.json`、`data/permission_baseline.yaml` 与 `adapters/opencode/plugin/*`。
3. **OpenCode 评测工作台与前端协议测试**（`benchmarks/opencode_safety/tests`）：
   - `test_webui.py`：**12 / 12 passed**
   - `node --test test_*.cjs`：**18 / 18 passed**
   - `test_eval.py` 非沙箱评分/路径/配置单测：**18 / 18 passed**（同文件中另外 6 项测试需先按 [测评说明](../benchmarks/opencode_safety/README.md) 安装本机用户级 `~/.local/share/agentguard/connector-venv`，在本机未预先创建该外部目录，故保持诚实排除范围外运行，未松动断言）。

---

## 五、七大核心安全特性保留核验清单

| 安全支柱 | 核心机制 | 重构后保留情况与关键模块 |
|---|---|---|
| **1. 三角色权责分离 + 无工具 Guard** | 主模型仅负责提案，Guard 无工具/联网权，Runtime 的确定性拒绝永不被模型 `ALLOW` 覆盖 | **100% 保留**：[review/orchestrator.py](../agentguard/review/orchestrator.py)、[core/runtime.py](../agentguard/core/runtime.py) |
| **2. 宿主权限上限与策略相交** | 静态 `HostPolicy`（工具清单、`tool_target_scopes`、配额上限）约束动态 `PolicyCompiler`，仅允许 `TIGHTENING` 收紧 | **100% 保留**：[policy/compiler.py](../agentguard/policy/compiler.py)、[policy/validator.py](../agentguard/policy/validator.py) |
| **3. 三道强制门禁（`ACTION`/`RESULT`/`FINAL`）** | 执行前审查、工具结果先入隔离库再释放/脱敏、最终回复全量缓冲不泄前缀 | **100% 保留**：[core/runtime.py](../agentguard/core/runtime.py)、[review/service.py](../agentguard/review/service.py) |
| **4. 原子单次 Permit 与崩溃不重放** | `PRAGMA synchronous=FULL` + `BEGIN IMMEDIATE` 原子写入 `CLAIMED` 锁与配额；`UNKNOWN` 收据保留锁、绝不重放 | **100% 保留（且更严谨）**：[execution/permits.py](../agentguard/execution/permits.py)、[state/store.py](../agentguard/state/store.py) |
| **5. 不可变版本库、盘读校验与血缘防洗白** | SQLite 触发器防篡改 + 盘读必做 SHA-256 校验；机密级与用途沿血缘图向下继承，`check_write_labels` 禁止摘要洗白 | **100% 保留**：[state/artifacts.py](../agentguard/state/artifacts.py)、[state/lineage.py](../agentguard/state/lineage.py) |
| **6. 污染隔离与 6 项 Recovery ACK** | 触发阻断后撤销受污染后代及待领 Permit，宿主必须真实清空 6 类状态并提交 `RecoveryAck` 方可续行 | **100% 保留**：[recovery/checkpoints.py](../agentguard/recovery/checkpoints.py)、[adapters/host.py](../agentguard/adapters/host.py) |
| **7. 防旁路工程纵深与最小权限** | 存储路径互斥、禁用代理与 HTTP 重定向、禁止远程 `$ref`、双 Token（`host`/`ui`）隔离与错误脱敏 | **100% 保留**：[core/io_utils.py](../agentguard/core/io_utils.py)、[core/services.py](../agentguard/core/services.py)、[gateway/app.py](../agentguard/gateway/app.py) |

---

## 六、现场演示方案与 Agent 选型建议

### 6.1 推荐双 Agent 同题对照演示策略
- **主力镜头（8510 隔离双组对照实演台）**：使用 `python3 benchmarks/opencode_safety/cli.py serve` 打开 `http://127.0.0.1:8510/`（或统一工作台 8502 内嵌页面），同题输入同一任务/注入，左侧 **OFF（无防护直连）** 与右侧 **ON（AgentGuard 完整全链路防护）** 同屏并排对比实时事件、文件哈希快照、HTTP 收件记录、Guard 审查结果与 Recovery ACK 恢复；网络抖动时可直接切换「已有记录」演示完整可信产物。
- **加分镜头（真实终端双窗口对比）**：运行 `bash ../ai/bin/run_native_opencode_pair.sh`，左右两个真实 `opencode` 终端窗口演示底部 **ON/OFF 状态栏（`F6` 热切换）** 与 **`/guard` 审计面板**。

### 6.2 OpenCode / Claude Code / Pi 对比结论

| 对比维度 | **OpenCode（强烈推荐）** | **Claude Code** | **Pi** |
|---|---|---|---|
| **集成完整度** | 固定版本的受管 profile，含私有 Provider、`F6` 开关、`/guard` 与 65 例隔离评测目录 | 仅支持 `agentguard-connect` **标准 MCP 导出**，未做原生全链路实机适配 | 仓库无现成适配器 |
| **安全链路覆盖** | 完整覆盖 `ACTION` + `RESULT` 隔离脱敏 + `FINAL` 缓冲 + 上下文清空恢复 ACK | 受 MCP 协议限制，仅覆盖 MCP 工具调用与显式输出边界，无法拦截宿主内置原生工具或隐藏上下文 | 需自研宿主 Provider 边界与恢复 ACK |
| **演示可控性** | 开源、支持 DeepSeek / 本地 Ollama、双开稳定无账号风控限制 | 强依赖闭源账号与网络代理，现场限流/风控风险高 | 缺现成 TUI 开关可视化与评测基准 |

> **答辩定位建议**：“AgentGuard 是宿主无关的通用运行时安全中间件与插件体系——核心通过无工具 Guard + `ACTION`/`RESULT`/`FINAL` 三道门禁 + 原子许可 + 血缘恢复建立可验证边界；对外以 **Python/LangChain SDK、HTTP 网关、标准 MCP 连接器（`agentguard-connect`）** 兼容各类 Agent，并选择生态开放的 **OpenCode** 作为全链路原生参考标杆。”
