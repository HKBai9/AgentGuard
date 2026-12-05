"""OpenCode native integration package (full-lifecycle host reference)."""
from .cli import attach, build_native_opencode_config, child_environment, create_native_app, find_sdk, install, load_native_settings, prepare, serve
from .host import NativeBinding, NativeController, NativeHost, NativeTask, NativeUpstream

__all__ = [
    "NativeBinding",
    "NativeController",
    "NativeHost",
    "NativeTask",
    "NativeUpstream",
    "attach",
    "build_native_opencode_config",
    "child_environment",
    "create_native_app",
    "find_sdk",
    "install",
    "load_native_settings",
    "prepare",
    "serve",
]
