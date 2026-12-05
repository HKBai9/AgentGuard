# 多宿主一键接入与发布包指南

AgentGuard 提供**零云端依赖、开箱即用**的确定性 Hook 防护引擎（`L0/L1/LT/L3/L4`），支持一条命令直接接入 **OpenCode**、**Claude Code**、**Pi** 与 **Codex** 的真实内建工具（`bash`/`read`/`write`/`edit`/`apply_patch`/`webfetch` 及 MCP 工具）。

## 一、从发布包一键安装

解压 `agentguard-release-<version>.tar.gz` 后，在目标项目目录执行：

```bash
# 接入 OpenCode（若本机尚未安装 opencode，可追加 --with-opencode 安装到独立 venv）
bash install.sh --host opencode --project /path/to/project --with-opencode

# 接入 Claude Code / Pi / Codex / 全部宿主
bash install.sh --host claude-code --project /path/to/project
bash install.sh --host pi --project /path/to/project
bash install.sh --host codex --project /path/to/project
bash install.sh --host all --project /path/to/project
```

## 二、通过 `pip install` + CLI 一键接入

```bash
pip install agentguard-<version>-py3-none-any.whl

# 项目级接入（生成 .agentguard/config.json、.agentguard/policy.yaml 及对应宿主插件/钩子）
agentguard install opencode --project /path/to/project
agentguard install claude-code --project /path/to/project
agentguard install pi --project /path/to/project
agentguard install codex --project /path/to/project

# 检查状态与零云端实机冒烟自检
agentguard status --project /path/to/project
agentguard doctor --project /path/to/project

# 查看实时拦截审计日志 / 无损卸载
agentguard hook audit --project /path/to/project --tail 20
agentguard uninstall all --project /path/to/project
```

> 使用 `--global` 可安装到用户全局配置目录（如 `~/.claude/settings.json`、`~/.codex/`、`~/.pi/agent/extensions/`、`~/.config/opencode/`）。

## 三、真实 OpenCode A/B 对照测试（未接入 vs 接入 AgentGuard）

```bash
# 运行自动化 5 场景对照测试（对照组：原生无防护 OpenCode；实验组：agentguard install opencode）
agentguard demo run --output /tmp/agentguard-opencode-ab
# 或直接运行独立脚本：
python scripts/demo_opencode_ab.py --output /tmp/agentguard-opencode-ab

# 启动交互式双窗实机对照（左侧无防护，右侧已接入）
agentguard demo interactive --output /tmp/agentguard-opencode-pair
```

默认 `--model-mode mock` 使用零 API 费用的本地 OpenAI 兼容驱动服务端，确保两路均运行**真实 OpenCode CLI 二进制 + 真实内建工具 + 真实文件系统与本机回环 HTTP 捕获器**；也可通过 `--model-mode live --provider-url ... --model ... --api-key-env ...` 接入真实云端或本地模型。

## 四、零依赖双版本便携 OpenCode 套装（可直接发给他人/带走运行）

若目标机器**没有安装 Python、Node.js 或 OpenCode**，可直接分发便携总包 `AgentGuard-Portable-<platform>-<version>.tar.gz`（Windows 为 `.zip`）：

```bash
# 构建全部 4 个平台（linux-arm64 / linux-x64 / windows-x64 / darwin-arm64）
python tools/release/build_portable.py
# 或仅构建指定平台：
agentguard pack-portable --targets linux-arm64 windows-x64
```

便携总包内含两套**完全独立、可单独拷贝带走**的 OpenCode 1.19.6：
- `opencode-plain/`：原生未接入 AgentGuard 的便携版 OpenCode
- `opencode-guarded/`：内置独立 Python 3.12 + 预装 AgentGuard 的防护版 OpenCode（完整保留 `/connect` 等原生功能）
- `demo/run-ab-test.sh`（Windows 为 `.bat`）：无需任何宿主机依赖，一键运行真实双 OpenCode 5 场景对照测试
- `demo/configure-model.sh`（Windows 为 `.bat`）：一键把同一模型/API 配置同步写入两版便携 OpenCode

