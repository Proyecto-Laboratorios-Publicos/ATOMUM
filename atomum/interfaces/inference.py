"""atomum/interfaces/inference.py
--------------------------------
Interfaz abstracta para motores de inferencia en ATOMUM.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

__all__ = ["InferenceEngine"]


class InferenceEngine(ABC):
    """Contrato base para adaptadores de inferencia (por ejemplo, Gemini o motores de prueba)."""

    @abstractmethod
    async def run(self, model_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Ejecuta una solicitud de inferencia con el modelo indicado y devuelve el resultado crudo."""
        raise NotImplementedError

    def health_check(self) -> dict[str, Any]:
        """Devuelve el estado operativo básico del motor de inferencia."""
        return {
            "configured": True,
            "engine": self.__class__.__name__,
        }
