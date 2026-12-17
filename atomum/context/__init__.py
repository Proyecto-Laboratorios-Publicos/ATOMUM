"""Módulo de gestión de contexto y persistencia de estado de ATOMUM."""

from __future__ import annotations

import logging

logger = logging.getLogger("atomum.context")

try:
    from .service import ContextService
except Exception as exc:  # pragma: no cover - fallback defensivo
    logger.warning("No se pudo importar ContextService: %s", exc)
    ContextService = None  # type: ignore[assignment]

try:
    from .stub_context import StubContextStore
except Exception as exc:  # pragma: no cover - fallback defensivo
    logger.warning("No se pudo importar StubContextStore: %s", exc)
    StubContextStore = None  # type: ignore[assignment]

__all__ = [
    "ContextService",
    "StubContextStore",
]
