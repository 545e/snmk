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
