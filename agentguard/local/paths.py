"""工程路径常量。

单独成模块的原因：包根的 ``__init__.py`` 会导入 ``sdk``，
所以 ``sdk`` 不能反过来从包根取常量（会形成循环导入）。
把路径常量放在这里，双方都从本模块取，依赖方向就清晰了。
"""

from __future__ import annotations

import os

# agentguard/local/ 的上两级，即工程根目录
_PACKAGE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROJECT_ROOT = os.path.dirname(_PACKAGE_ROOT)

# 默认权限基线策略
_source_config = os.path.join(PROJECT_ROOT, "config", "permission_baseline.yaml")
DEFAULT_CONFIG_PATH = (_source_config if os.path.isfile(_source_config) else
                       os.path.join(_PACKAGE_ROOT, "data", "permission_baseline.yaml"))

# 演示用虚拟文件系统的真实根目录
_source_vfs = os.path.join(PROJECT_ROOT, "sandbox", "sandbox_fake")
VFS_ROOT = os.path.abspath(os.environ.get("AGENTGUARD_VFS_ROOT") or
                         (_source_vfs if os.path.isdir(_source_vfs) else
                          os.path.join(os.getcwd(), "sandbox", "sandbox_fake")))

__all__ = ["PROJECT_ROOT", "DEFAULT_CONFIG_PATH", "VFS_ROOT"]
