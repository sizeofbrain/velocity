import os
import sys

from .base import CapabilityDeclaration, PlatformAdapter, PlatformCapabilityReport, ProcessSummary
from .android import AndroidPlatformAdapter
from .linux import LinuxPlatformAdapter
from .windows import WindowsPlatformAdapter


def get_platform_adapter() -> PlatformAdapter:
    if os.name == "nt":
        return WindowsPlatformAdapter()
    if "ANDROID_ROOT" in os.environ or "TERMUX_VERSION" in os.environ:
        return AndroidPlatformAdapter()
    return LinuxPlatformAdapter()


__all__ = [
    "AndroidPlatformAdapter",
    "CapabilityDeclaration",
    "LinuxPlatformAdapter",
    "PlatformAdapter",
    "PlatformCapabilityReport",
    "ProcessSummary",
    "WindowsPlatformAdapter",
    "get_platform_adapter",
]
