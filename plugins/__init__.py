import sys
import types

from plugins.base_plugin import BaseSecurityPlugin
from plugins.events import PluginEventBus, plugin_event_bus
from plugins.sdk import (
    BasePlugin,
    PluginCategory,
    PluginContext,
    PluginExecutionResult,
    PluginHealthStatus,
    PluginManifest,
    PluginState,
)


def __getattr__(name):
    """Load the heavy plugin manager only when it is actually requested."""
    if name in ("SecurityPluginManager", "plugin_manager"):
        from plugins.plugin_manager import SecurityPluginManager, plugin_manager

        value = SecurityPluginManager if name == "SecurityPluginManager" else plugin_manager
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


class _PluginsPackage(types.ModuleType):
    """Keep ``plugins.plugin_manager`` resolving to the shared singleton.

    ``import plugins.plugin_manager`` makes the import machinery bind the
    submodule on the package after it finishes executing, which would hide the
    singleton that the historical eager ``from ... import plugin_manager``
    exposed. Resolving the name dynamically keeps both import styles equal
    without loading the manager at package import time.
    """

    def __getattribute__(self, name):
        if name == "plugin_manager":
            submodule = sys.modules.get("plugins.plugin_manager")
            if submodule is not None and hasattr(submodule, "plugin_manager"):
                return submodule.plugin_manager
        return types.ModuleType.__getattribute__(self, name)


sys.modules[__name__].__class__ = _PluginsPackage

__all__ = [
    "BasePlugin",
    "BaseSecurityPlugin",
    "PluginCategory",
    "PluginContext",
    "PluginEventBus",
    "PluginExecutionResult",
    "PluginHealthStatus",
    "PluginManifest",
    "PluginState",
    "SecurityPluginManager",
    "plugin_event_bus",
    "plugin_manager",
]
