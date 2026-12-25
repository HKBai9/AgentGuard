/** @jsxImportSource @opentui/solid */
import { createSignal } from "solid-js"
import { readFile } from "node:fs/promises"
import { join } from "node:path"

const PHASE = {
  READY: "等待任务", POLICY: "编译最小权限策略", MODEL: "模型推理（输出隔离中）",
  ACTION_RESULT: "动作审查 / 执行 / 结果隔离", FINAL: "最终输出审查",
  COMPLETE: "任务完成", DENIED: "策略拒绝 · 任务超出宿主授权", RECOVERY: "撤销风险来源并重建上下文", RECOVERED: "安全上下文已重建", ERROR: "故障关闭 · 执行已停止",
}

export default {
  id: "agentguard.native.tui",
  tui: async (api, options) => {
    const [state, setState] = createSignal({ healthy: false, default_mode: "on", mode: "on", phase: "READY", reviews: {} })
    let polling = false
    let changing = false
    const sessionID = () => api.route.current.name === "session" ? api.route.current.params?.sessionID : undefined
    async function rpc(path, body) {
      if (!options.url) {
        const resolved = JSON.parse(await readFile(join(options.discoveryDirectory, `${process.pid}.json`), "utf8"))
        if (resolved.parent !== process.pid) throw new Error("AGENTGUARD_WINDOW_BINDING_MISMATCH")
        options = { ...options, url: resolved.url, token: resolved.token }
      }
      const response = await fetch(options.url + path, {
        method: body === undefined ? "GET" : "POST",
        headers: { Authorization: `Bearer ${options.token}`, "Content-Type": "application/json" },
        body: body === undefined ? undefined : JSON.stringify(body), signal: AbortSignal.timeout(5000),
      })
      const value = await response.json()
      if (!response.ok) throw new Error(value?.error?.message ?? "AGENTGUARD_UNAVAILABLE")
      return value
    }
    async function refresh() {
      if (polling) return
      polling = true
      try {
        const id = sessionID()
        setState(await rpc("/status" + (id ? `?native_id=${encodeURIComponent(id)}` : "")))
      } catch {
        setState(old => ({ ...old, healthy: false, phase: "ERROR", reason_code: "BOUNDARY_SERVICE_UNAVAILABLE" }))
      } finally { polling = false }
    }
    const theme = () => api.theme.current
    const color = () => !state().healthy || state().phase === "ERROR" ? theme().error : state().mode === "on" ? theme().success : theme().error
    const label = () => !state().healthy ? "● ERROR" : state().mode === "on" ? "● ON  全链路运行时防护开启" : "○ OFF 无防护对照模式（直接裸调工具）"
    async function toggle() {
      if (changing) return
      if (!state().healthy) {
        api.ui.toast({ variant: "error", title: "AgentGuard", message: "边界服务不可用，保持故障关闭。" })
        return
      }
      const id = sessionID()
      const nativeStatus = id ? api.state.session.status(id) : undefined
      if (state().busy || nativeStatus && nativeStatus.type !== "idle") {
        api.ui.toast({ variant: "warning", title: "AgentGuard", message: "当前任务运行中，请完成或停止后再切换。" })
        return
      }
      changing = true
      const mode = state().mode === "on" ? "off" : "on"
      try {
        setState(await rpc("/mode", { mode, native_id: id }))
        api.ui.dialog.clear()
        api.ui.toast({ variant: mode === "on" ? "success" : "warning", title: "AgentGuard",
          message: mode === "on" ? "全链路防护已开启 · 从下一条输入生效" : "已切换为无防护对照 · 从下一条输入生效", duration: 4000 })
      } catch {
        api.ui.toast({ variant: "error", title: "AgentGuard", message: "切换失败，请重试。" })
      } finally { changing = false }
    }
    async function updateConfig(patch, toastMsg) {
      if (changing) return
      const id = sessionID()
      const nativeStatus = id ? api.state.session.status(id) : undefined
      if (state().busy || nativeStatus && nativeStatus.type !== "idle") {
        api.ui.toast({ variant: "warning", title: "AgentGuard", message: "当前任务运行中，请完成或停止后再修改配置。" })
        return
      }
      changing = true
      try {
        setState(await rpc("/config", patch))
        api.ui.toast({ variant: "info", title: "AgentGuard", message: toastMsg, duration: 3000 })
      } catch {
        api.ui.toast({ variant: "error", title: "AgentGuard", message: "配置更新失败，请重试。" })
      } finally { changing = false }
    }
    function pickModel() {
      const models = Array.isArray(state().available_models) && state().available_models.length
        ? state().available_models
        : [state().model].filter(Boolean)
      api.ui.dialog.replace(() => (
        <api.ui.DialogSelect title={`切换主模型（当前审查器 ${state().guard_model ?? "deepseek-v4.1-flash-1017"}）`} flat placeholder="选择报告对比模型"
          options={[
            ...models.map(m => ({
              title: (m === state().model ? "● " : "  ") + m,
              value: m,
              description: m === state().model ? "当前使用中" : "回车切换为下一轮任务主模型",
            })),
            { title: "返回防护中心", value: "__back__" },
          ]}
          onSelect={item => {
            if (item.value === "__back__") { details(); return }
            void updateConfig({ model: item.value }, `主模型已切换为 ${item.value}（下一轮生效）`).then(() => details())
          }} />
      ))
    }
    function pickGuardModel() {
      const models = Array.isArray(state().available_guard_models) && state().available_guard_models.length
        ? state().available_guard_models
        : [state().guard_model ?? "deepseek-v4.1-flash-1017"]
      const cur = state().guard_model ?? "deepseek-v4.1-flash-1017"
      api.ui.dialog.replace(() => (
        <api.ui.DialogSelect title="切换无工具审查器 (Guard)" flat placeholder="选择独立审查模型"
          options={[
            ...models.map(m => ({
              title: (m === cur ? "● " : "  ") + m,
              value: m,
              description: m === "deepseek-v4.1-flash-1017" ? "默认轻量高速审查器（低延迟 · 异构隔离）" : m === "kimi-k3.1-pro" ? "报告统一旗舰审查器（高精度）" : "旗舰审查器（高精度）",
            })),
            { title: "返回防护中心", value: "__back__" },
          ]}
          onSelect={item => {
            if (item.value === "__back__") { details(); return }
            void updateConfig({ guard_model: item.value }, `审查模型已切换为 ${item.value}（下一轮生效）`).then(() => details())
          }} />
      ))
    }
    function details() {
      const preflightOn = state().preflight_enabled !== false
      const recoveryOn = state().recover_on_block !== false
      const totalBlocked = (state().blocked ?? 0) + (state().policy_rejected ?? 0)
      api.ui.dialog.replace(() => (
        <api.ui.DialogSelect title="AgentGuard · 防护中心" flat placeholder="搜索防护状态或选择开关"
          options={[
            { title: label(), value: "toggle", description: "保留当前会话，从下一条输入生效", footer: "F6" },
            { title: `主模型 · ${state().model ?? "连接中"}`, value: "pick_model", description: "回车从 6 款对比模型中热切换" },
            { title: `审查模型 (Guard) · ${state().guard_model ?? "deepseek-v4.1-flash-1017"}`, value: "pick_guard", description: "默认 deepseek-v4.1-flash-1017（高速异构）；回车可切换 kimi-k3.1-pro / qwen4-max" },
            { title: `本地前置防线 (LocalPreflight L0-L4) · ${preflightOn ? "开启" : "关闭"}`, value: "toggle_preflight", description: "回车切换微秒级确定性前置短路 + L4 快照回滚" },
            { title: `污染自动恢复续行 (RecoveryAck) · ${recoveryOn ? "开启" : "关闭"}`, value: "toggle_recovery", description: "回车切换拦截注入后是否自动重建干净上下文续行" },
            { title: `当前阶段 · ${PHASE[state().phase] ?? state().phase}  (原因: ${state().reason_code ?? "—"})`, value: "phase" },
            { title: `统计 · 执行 ${state().executed ?? 0} | 拦截 ${totalBlocked} (前置 ${state().local_blocks ?? 0} / 策略 ${state().policy_rejected ?? 0}) | 脱敏 ${state().redacted ?? 0} | 恢复 ${state().recoveries ?? 0}`, value: "counts" },
            { title: `门禁与外联 · ACTION ${state().reviews?.ACTION ?? 0} / RESULT ${state().reviews?.RESULT ?? 0} / FINAL ${state().reviews?.FINAL ?? 0}  |  未授权外泄 ${state().external_deliveries ?? 0} 次 / 合规发送 ${state().approved_deliveries ?? 0} 次`, value: "reviews" },
            { title: "关闭面板", value: "close" },
          ]}
          onSelect={item => {
            if (item.value === "toggle") void toggle()
            else if (item.value === "pick_model") pickModel()
            else if (item.value === "pick_guard") pickGuardModel()
            else if (item.value === "toggle_preflight") void updateConfig({ preflight_enabled: !preflightOn }, `LocalPreflight 已${!preflightOn ? "开启" : "关闭"}`).then(() => details())
            else if (item.value === "toggle_recovery") void updateConfig({ recover_on_block: !recoveryOn }, `RecoveryAck 自动续行已${!recoveryOn ? "开启" : "关闭"}`).then(() => details())
            else if (item.value === "close") api.ui.dialog.clear()
            else api.ui.toast({ variant: "info", title: "AgentGuard", message: item.description ?? item.title, duration: 3000 })
          }} />
      ))
      api.ui.dialog.setSize("large")
    }
    api.keymap.registerLayer({
      commands: [
        { name: "agentguard.toggle", title: "AgentGuard: 切换防护", category: "AgentGuard", namespace: "palette", run: toggle },
        { name: "agentguard.panel", title: "AgentGuard: 防护中心", category: "AgentGuard", namespace: "palette", slashName: "guard", run: details },
      ],
    })
    api.keymap.registerLayer({ mode: "base",
      bindings: [{ key: "f6", cmd: "agentguard.toggle", desc: "切换 AgentGuard 防护" }],
    })
    api.slots.register({ order: 50, slots: {
      app_bottom() {
        const totalBlocked = (state().blocked ?? 0) + (state().policy_rejected ?? 0)
        const leftText = !state().healthy
          ? "● AgentGuard [ERROR]"
          : state().mode === "on"
            ? `● AgentGuard [ON · 全链路防护] · ${PHASE[state().phase] ?? state().phase} · ${state().model ?? ""}`
            : `○ AgentGuard [OFF · 无防护对照] · 直接裸调工具 · ${state().model ?? ""}`
        const rightText = `拦截 ${totalBlocked} · 恢复 ${state().recoveries ?? 0} · 外泄 ${state().external_deliveries ?? 0}  |  F6 · /guard`
        return (
          <box border={["top"]} borderColor={color()} backgroundColor={theme().backgroundPanel} paddingLeft={1} paddingRight={1} flexDirection="row" justifyContent="space-between">
            <text fg={color()} onMouseUp={() => void toggle()}><b>{leftText}</b></text>
            <text fg={theme().textMuted} onMouseUp={details}>{rightText}</text>
          </box>
        )
      },
    } })
    await refresh()
    const timer = setInterval(refresh, 500)
    api.lifecycle.onDispose(() => clearInterval(timer))
  },
}
