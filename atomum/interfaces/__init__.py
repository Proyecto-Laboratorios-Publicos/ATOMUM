from __future__ import annotations

from importlib import import_module
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from atomum.interfaces.context import ContextStore
    from atomum.interfaces.inference import InferenceEngine
    from atomum.interfaces.planning import Planner

__all__ = [
    "ContextStore",
    "InferenceEngine",
    "Planner",
]

_EXPORTS: dict[str, tuple[str, str]] = {
    "ContextStore": ("atomum.interfaces.context", "ContextStore"),
    "InferenceEngine": ("atomum.interfaces.inference", "InferenceEngine"),
    "Planner": ("atomum.interfaces.planning", "Planner"),
}


def __getattr__(name: str) -> Any:
    target = _EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module '{__name__}' has no attribute '{name}'")
    module_name, attr_name = target
    module = import_module(module_name)
    value = getattr(module, attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
