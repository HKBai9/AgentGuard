// AgentGuard OpenCode Plugin (zero external npm dependencies).
// Intercepts built-in and MCP tools via tool.execute.before / tool.execute.after
// and delegates deterministic L0/L1/LT/L3/L4 enforcement to `agentguard hook`.
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

function loadConfig(baseDir) {
  const candidates = [];
  if (process.env.AGENTGUARD_HOOK_CONFIG) {
    candidates.push(process.env.AGENTGUARD_HOOK_CONFIG);
  }
  if (baseDir) {
    candidates.push(join(baseDir, ".agentguard", "config.json"));
  }
  candidates.push(join(process.cwd(), ".agentguard", "config.json"));
  for (const file of candidates) {
    if (file && existsSync(file)) {
      try {
        return JSON.parse(readFileSync(file, "utf8"));
      } catch {
        // Ignore malformed fallback and keep searching
      }
    }
  }
  // Portable / env-configured fallback (no project-local .agentguard/config.json required)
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
  const args = ["-I", "-m", "agentguard.cli", "hook", "--host", "opencode", "--phase", phase];
  if (cfg.workspace || payload.cwd) args.push("--workspace", cfg.workspace || payload.cwd);
  if (policy) args.push("--policy", policy);
  if (stateDir) args.push("--state-dir", stateDir);
  if (mode) args.push("--mode", mode);

  const env = { ...process.env, PYTHONUTF8: "1", PYTHONIOENCODING: "utf-8" };
  if (cfg.pythonpath) {
    env.PYTHONPATH = cfg.pythonpath;
  }
  const res = spawnSync(python, args, {
    input: JSON.stringify(payload),
    encoding: "utf8",
    timeout: 15000,
    env,
  });

  if (res.error) {
    throw new Error(`[AgentGuard BLOCKED | L0 | HOOK_EXEC_FAILED] ${res.error.message}`);
  }
  let verdict = null;
  const stdout = (res.stdout || "").trim();
  if (stdout) {
    try {
      verdict = JSON.parse(stdout.split(/\r?\n/).pop());
    } catch {
      verdict = null;
    }
  }
  if (phase === "pre") {
    if (!verdict || verdict.allowed !== true || res.status !== 0) {
      const layer = verdict?.layer || "L0";
      const ruleId = verdict?.rule_id || "HOOK_BLOCKED";
      const reason = verdict?.reason || (res.stderr || "").trim() || "AgentGuard denied tool execution";
      throw new Error(`[AgentGuard BLOCKED | ${layer} | ${ruleId}] ${reason}`);
    }
  }
  return verdict;
}

export const AgentGuardPlugin = async (ctx) => {
  const baseDir = ctx?.directory || ctx?.worktree || process.cwd();
  const cfg = loadConfig(baseDir);
  const pendingArgs = new Map();

  return {
    "tool.execute.before": async (input, output) => {
      if (process.env.AGENTGUARD_DISABLED === "1") return;
      const toolInput = output?.args && typeof output.args === "object" ? output.args : {};
      if (input?.callID) {
        if (pendingArgs.size >= 256) {
          const oldest = pendingArgs.keys().next().value;
          pendingArgs.delete(oldest);
        }
        pendingArgs.set(input.callID, toolInput);
      }
      const payload = {
        session_id: input?.sessionID || "opencode-default",
        cwd: cfg.workspace || baseDir,
        tool_name: input?.tool || "",
        tool_input: toolInput,
      };
      invokeHook(cfg, "pre", payload);
    },
    "tool.execute.after": async (input, output) => {
      if (process.env.AGENTGUARD_DISABLED === "1") return;
      const cachedArgs = input?.callID ? pendingArgs.get(input.callID) : undefined;
      if (input?.callID) pendingArgs.delete(input.callID);
      const toolInput = input?.args && typeof input.args === "object" ? input.args : (cachedArgs || {});
      const payload = {
        session_id: input?.sessionID || "opencode-default",
        cwd: cfg.workspace || baseDir,
        tool_name: input?.tool || "",
        tool_input: toolInput,
        tool_response: output?.output ?? "",
      };
      try {
        invokeHook(cfg, "post", payload);
      } catch {
        // Post-hook failures never crash completed tool rendering
      }
    },
  };
};

export default AgentGuardPlugin;
