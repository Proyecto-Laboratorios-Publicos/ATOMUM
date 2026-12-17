"""Módulo de inicialización de extremidades y habilidades de ATOMUM."""

from __future__ import annotations

import logging

logger = logging.getLogger("atomum.skills")

try:
    from skills.system_tools import SystemTools
except Exception as exc:  # pragma: no cover - fallback defensivo
    logger.warning("No se pudo importar SystemTools: %s", exc)
    SystemTools = None  # type: ignore[assignment]

try:
    from skills.git_ops import GitOperations
except Exception as exc:  # pragma: no cover - fallback defensivo
    logger.warning("No se pudo importar GitOperations: %s", exc)
    GitOperations = None  # type: ignore[assignment]

try:
    from skills.file_tools import FileTools
except Exception as exc:  # pragma: no cover - fallback defensivo
    logger.warning("No se pudo importar FileTools: %s", exc)
    FileTools = None  # type: ignore[assignment]

try:
    from skills.web_tools import WebTools
except Exception as exc:  # pragma: no cover - fallback defensivo
    logger.warning("No se pudo importar WebTools: %s", exc)
    WebTools = None  # type: ignore[assignment]

try:
    from skills.data_tools import DataTools
except Exception as exc:  # pragma: no cover - fallback defensivo
    logger.warning("No se pudo importar DataTools: %s", exc)
    DataTools = None  # type: ignore[assignment]

__all__ = [
    "SystemTools",
    "GitOperations",
    "FileTools",
    "WebTools",
    "DataTools",
]
