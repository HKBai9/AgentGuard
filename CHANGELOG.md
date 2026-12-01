# Changelog

All notable changes to AgentGuard are documented in this file.

## [Unreleased] - Unified Architecture & Performance Refactoring (`refactor/unified-architecture`)

### Architecture Unification
- **Eliminated artificial `v1`/`v2`/`legacy`/`stage1` split**: Consolidated all modules under unified package boundaries:
  - `agentguard.core` (`contracts`, `ports`, `schema`, `runtime`, `bootstrap`, `application`, `registry`, `services`, `common`, `io_utils`)
  - Top-level security subsystems: `agentguard.{policy,review,execution,state,recovery}`
  - Pluggable host adapters: `agentguard.adapters.{host,python,framework,http,mcp,external}` and `agentguard.adapters.opencode`
  - Service & tooling packages: `agentguard.{gateway,connect,workbench}`
  - Zero-cloud local engine: `agentguard.local` (re-exported smoothly from `agentguard/__init__.py`)
- **Unified HTTP routes, environment variables & CLI entry points**:
  - Gateway routes standardized to `/api/sessions` and `/api/openapi.json` (replacing `/v2/*`).
  - Env vars standardized to `AGENTGUARD_*` and `AGENTGUARD_LOCAL_UI_URL` (`.env.example`, `config/runtime.example.json`).
  - CLI entry points standardized in `pyproject.toml`: `agentguard`, `agentguard-gateway`, `agentguard-agent`, `agentguard-console`, `agentguard-workbench`, `agentguard-connect`, `agentguard-opencode`, `agentguard-opencode-pair`.
- **Reorganized outer directories & test suites**:
  - `ui/app.py`, `start_workbench.ps1`, `examples/runtime/`, `tools/release/`, `benchmarks/scenarios/` (`none`/`local`/`dual`/`guarded`), `tests/{local,contracts,runtime,review,host,integration,fixtures}/`, `docs/{guide,examples,tasks}/`.

### Performance & Modularity
- Added `agentguard/core/io_utils.py` (`private_write`, `load_environment`, `outside_tools`) and shared `NoRedirectHandler` / `http_request_json` in `agentguard/core/services.py`.
- Rewrote `Lineage.closure()` in `agentguard/state/lineage.py` from $O(V \cdot E)$ fixed-point scanning to $O(V + E)$ adjacency-list BFS.
- Added direct `Store.get_model()` / `all_models()` / `get_raw()` / `list_sessions_raw()`, single-connection `Artifacts.read()` reuse, `resolve_ref()` connection consistency fix, and `list_with_status()` to remove N+1 queries across `gateway/app.py` and `review/orchestrator.py`.
- Precompiled `Draft202012Validator` and path/endpoint lookup maps in `ToolRegistry` / `Catalog`.
- Extracted `agentguard/review/orchestrator.py` and split long lifecycle methods across `core/runtime.py`, `adapters/host.py`, `adapters/opencode/{cli,host}.py`, `workbench/console.py`, and `benchmarks/opencode_safety/{worker,webui}.py`.
- Verified **~2.55x–2.70x speedup** on 20-call offline runtime batches (`3.344 s` baseline -> `1.239 s` post-perf -> `1.313 s` post-unification) with zero relaxed security checks.

### GitHub Repository & CI Hygiene
- Added MIT `LICENSE`, GitHub Actions workflow `.github/workflows/ci.yml`, `docs/REFACTORING_REPORT.md`, and `CHANGELOG.md`.
- Updated `requirements-extras.lock.txt`, cleaned `.gitignore`, removed duplicate `[tool.pytest.ini_options]` warning in `pyproject.toml`, and repaired all relative Markdown cross-links across `docs/`.
