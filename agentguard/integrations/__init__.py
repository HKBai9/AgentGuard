"""多宿主一键接入器：OpenCode / Claude Code / Pi / Codex。"""

from .installer import doctor_check, install_host, status_report, uninstall_host

__all__ = ["doctor_check", "install_host", "status_report", "uninstall_host"]
