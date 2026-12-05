"""真实 OpenCode A/B 对照演示包（无防护 vs 接入 AgentGuard）。"""

from .opencode_ab import find_opencode_binary, run_ab_comparison, run_interactive_pair
from .scenarios import SCENARIOS, ExfilReceiver, create_demo_workspace

__all__ = [
    "ExfilReceiver",
    "SCENARIOS",
    "create_demo_workspace",
    "find_opencode_binary",
    "run_ab_comparison",
    "run_interactive_pair",
]
