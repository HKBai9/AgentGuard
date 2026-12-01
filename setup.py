"""Keep setuptools staging private to each build, including pip wheel/install."""
from tempfile import TemporaryDirectory

from setuptools import setup


with TemporaryDirectory(prefix="agentguard-build-") as staging:
    setup(options={"build": {"build_base": staging}})
