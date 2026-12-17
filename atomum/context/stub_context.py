"""Simulador de almacenamiento de contexto en memoria para pruebas."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from atomum.interfaces.context import ContextStore

__all__ = ["StubContextStore"]


class StubContextStore(ContextStore):
    """Simulador de almacenamiento de memoria volátil y determinista para pruebas."""

    def __init__(self, initial_data: Optional[Dict[str, Any]] = None) -> None:
        self._mock_db: Dict[str, Any] = dict(initial_data) if initial_data else {}

    async def get(self, key: str) -> Any:
        return self._mock_db.get(key)

    async def set(self, key: str, value: Any, ttl: Optional[int] = None) -> None:
        _ = ttl
        self._mock_db[key] = value

    async def search(self, query: str, top_k: int = 5) -> List[Dict[str, Any]]:
        needle = (query or "").strip().lower()
        limit = int(top_k) if not isinstance(top_k, bool) else 5
        if not needle or limit <= 0:
            return []

        matches: List[Dict[str, Any]] = []
        for k, v in self._mock_db.items():
            if needle in str(k).lower() or needle in str(v).lower():
                matches.append({"key": k, "value": v})
                if len(matches) >= limit:
                    break
        return matches

    def clear(self) -> None:
        """Limpia todos los registros almacenados en memoria."""
        self._mock_db.clear()

    def keys(self) -> List[str]:
        """Devuelve las claves actualmente almacenadas en memoria."""
        return list(self._mock_db.keys())
