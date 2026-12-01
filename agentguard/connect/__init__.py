"""Universal external agent connector, preflight checks, and handoff bundles."""
from ..core.io_utils import load_environment, outside_tools, private_write
from .cli import client_config, command_for, merge_config, run_opencode
from .profiles import PROFILES, capability_rows, export_bundle, initialize, preflight

__all__ = [
    "PROFILES",
    "capability_rows",
    "client_config",
    "command_for",
    "export_bundle",
    "initialize",
    "load_environment",
    "merge_config",
    "outside_tools",
    "preflight",
    "private_write",
    "run_opencode",
]
