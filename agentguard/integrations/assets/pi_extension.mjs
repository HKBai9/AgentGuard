// AgentGuard Pi Coding Agent Extension (zero external npm dependencies).
// Hooks `tool_call` (pre) and `tool_result` (post) and registers `/guard`.
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

function loadConfig(baseDir) {
  const candidates = [
    process.env.AGENTGUARD_HOOK_CONFIG,
    baseDir ? join(baseDir, ".agentguard", "config.json") : "",
    join(process.cwd(), ".agentguard", "config.json"),
  ].filter(Boolean);
  for (const file of candidates) {
    if (existsSync(file)) {
      try {
        return JSON.parse(readFileSync(file, "utf8"));
      } catch {
        // Continue searching
      }
    }
  }
  const fallback = {};
  if (process.env.AGENTGUARD_PYTHON) fallback.python = process.env.AGENTGUARD_PYTHON;
  if (process.env.AGENTGUARD_POLICY) fallback.policy = process.env.AGENTGUARD_POLICY;
  if (process.env.AGENTGUARD_STATE_DIR) fallback.state_dir = process.env.AGENTGUARD_STATE_DIR;
  if (process.env.AGENTGUARD_MODE) fallback.mode = process.env.AGENTGUARD_MODE;
  return fallback;
}

function invokeHook(cfg, phase, payload) {
  const python = cfg.python || process.env.AGENTGUARD_PYTHON || "python3";
  const policy = cfg.policy || process.env.AGENTGUARD_POLICY;
  const stateDir = cfg.state_dir || process.env.AGENTGUARD_STATE_DIR;
  const mode = cfg.mode || process.env.AGENTGUARD_MODE;
  const args = ["-I", "-m", "agentguard.cli", "hook", "--host", "pi", "--phase", phase];
  if (cfg.workspace || payload.cwd) args.push("--workspace", cfg.workspace || payload.cwd);
  if (policy) args.push("--policy", policy);
  if (stateDir) args.push("--state-dir", stateDir);
  if (mode) args.push("--mode", mode);

  const env = { ...process.env, PYTHONUTF8: "1", PYTHONIOENCODING: "utf-8" };
  if (cfg.pythonpath) env.PYTHONPATH = cfg.pythonpath;

  const res = spawnSync(python, args, {
    input: JSON.stringify(payload),
    encoding: "utf8",
    timeout: 15000,
    env,
  });
  if (res.error) {
    return { allowed: false, layer: "L0", rule_id: "HOOK_EXEC_FAILED", reason: res.error.message };
  }
  const stdout = (res.stdout || "").trim();
  if (!stdout) {
    return { allowed: res.status === 0, layer: "L0", rule_id: "HOOK_EMPTY_OUTPUT", reason: (res.stderr || "").trim() || "No output from AgentGuard hook" };
  }
  try {
    return JSON.parse(stdout.split(/\r?\n/).pop());
  } catch {
    return { allowed: false, layer: "L0", rule_id: "HOOK_INVALID_JSON", reason: stdout };
  }
}

export default function (pi) {
  pi.on("tool_call", async (event, ctx) => {
    if (process.env.AGENTGUARD_DISABLED === "1") return;
    const cfg = loadConfig(ctx?.cwd || process.cwd());
    const verdict = invokeHook(cfg, "pre", {
      session_id: ctx?.sessionId || "pi-default",
      cwd: cfg.workspace || ctx?.cwd || process.cwd(),
      tool_name: event?.toolName || "",
      tool_input: event?.input && typeof event.input === "object" ? event.input : {},
    });
    if (!verdict || verdict.allowed !== true) {
      const msg = `[AgentGuard BLOCKED | ${verdict?.layer || "L1"} | ${verdict?.rule_id || "BLOCKED"}] ${verdict?.reason || "Blocked by policy"}`;
      return { block: true, reason: msg, terminate: Boolean(verdict?.frozen) };
    }
  });

  pi.on("tool_result", async (event, ctx) => {
    if (process.env.AGENTGUARD_DISABLED === "1") return;
    const cfg = loadConfig(ctx?.cwd || process.cwd());
    const text = Array.isArray(event?.content)
      ? event.content.map((c) => (typeof c?.text === "string" ? c.text : "")).join("\n")
      : String(event?.content ?? "");
    const verdict = invokeHook(cfg, "post", {
      session_id: ctx?.sessionId || "pi-default",
      cwd: cfg.workspace || ctx?.cwd || process.cwd(),
      tool_name: event?.toolName || "",
      tool_input: event?.input && typeof event.input === "object" ? event.input : {},
      tool_response: text,
      isError: Boolean(event?.isError),
    });
    if (verdict?.tainted && text) {
      return {
        content: [
          ...((Array.isArray(event?.content) ? event.content : [{ type: "text", text }])),
          { type: "text", text: `\n[AgentGuard LT] ${verdict.reason}` },
        ],
      };
    }
  });

  pi.registerCommand("guard", {
    description: "查看 AgentGuard 审计日志",
    handler: async (_args, ctx) => {
      const cfg = loadConfig(ctx?.cwd || process.cwd());
      const python = cfg.python || process.env.AGENTGUARD_PYTHON || "python3";
      const cmdArgs = ["-I", "-m", "agentguard.cli", "hook", "audit", "--tail", "8"];
      if (cfg.state_dir) cmdArgs.push("--state-dir", cfg.state_dir);
      const res = spawnSync(python, cmdArgs, { encoding: "utf8", timeout: 5000 });
      ctx?.ui?.notify?.((res.stdout || res.stderr || "AgentGuard active").trim(), "info");
    },
  });
}
