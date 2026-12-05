from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Optional

import httpx

from atomum.interfaces.context import ContextStore
from config.settings import settings

logger = logging.getLogger(__name__)


def _resolve_token(raw_token: Any) -> str:
    """Extrae un string limpio de token aunque venga envuelto en SecretStr."""
    if raw_token is None:
        return ""
    if hasattr(raw_token, "get_secret_value"):
        try:
            return str(raw_token.get_secret_value() or "").strip()
        except Exception:
            return ""
    return str(raw_token).strip()


class ContextService(ContextStore):
    """Almacén asíncrono de contexto respaldado por Upstash Redis REST con fallback local."""

    def __init__(self) -> None:
        self.redis_url: Optional[str] = (
            settings.UPSTASH_REDIS_REST_URL.strip()
            if getattr(settings, "UPSTASH_REDIS_REST_URL", None)
            else None
        )
        self.redis_token: str = _resolve_token(
            getattr(settings, "UPSTASH_REDIS_REST_TOKEN", None)
        )
        self.namespace: str = "atomum:context"
        self._fallback_cache: Dict[str, Any] = {}
        self._warned_missing_creds: bool = False

    async def _redis_call(self, command: str, *args: Any) -> Optional[Any]:
        """Realiza una llamada asíncrona a la API REST de Upstash Redis."""
        if not self.redis_url or not self.redis_token:
            if not self._warned_missing_creds:
                logger.warning("Credenciales de Redis no configuradas; usando caché local.")
                self._warned_missing_creds = True
            return None

        url = self.redis_url.rstrip("/")
        headers = {
            "Authorization": f"Bearer {self.redis_token}",
            "Content-Type": "application/json",
        }
        payload = [command] + list(args)

        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                response = await client.post(url, headers=headers, json=payload)
                response.raise_for_status()
                data = response.json()
                return data.get("result") if isinstance(data, dict) else data
        except httpx.HTTPStatusError as exc:
            status_code = exc.response.status_code if exc.response is not None else "unknown"
            logger.error(
                f"Error HTTP {status_code} en Redis REST API ({url}): {exc}"
            )
            return None
        except Exception as exc:
            logger.error(f"Error en llamada a Redis REST API ({url}): {exc}")
            return None

    async def get(self, key: str) -> Any:
        """Recupera un valor del almacén de contexto según su clave."""
        redis_key = f"{self.namespace}:{key}"
        raw_value = await self._redis_call("GET", redis_key)

        if raw_value is not None:
            if isinstance(raw_value, str):
                try:
                    parsed = json.loads(raw_value)
                except json.JSONDecodeError:
                    parsed = raw_value
            else:
                parsed = raw_value
            self._fallback_cache[redis_key] = parsed
            return parsed

        return self._fallback_cache.get(redis_key)

    async def set(self, key: str, value: Any, ttl: Optional[int] = None) -> None:
        """Establece un valor en el almacén de contexto."""
        redis_key = f"{self.namespace}:{key}"
        self._fallback_cache[redis_key] = value
        serialized_value = json.dumps(value, ensure_ascii=False)

        if ttl is not None and ttl > 0:
            await self._redis_call("SETEX", redis_key, int(ttl), serialized_value)
        else:
            await self._redis_call("SET", redis_key, serialized_value)

    async def search(self, query: str, top_k: int = 5) -> List[Dict[str, Any]]:
        """Busca coincidencias en el contexto en caché según una consulta textual."""
        needle = (query or "").strip().lower()
        if not needle or top_k <= 0:
            return []

        matches: List[Dict[str, Any]] = []
        for full_key, val in self._fallback_cache.items():
            serialized = json.dumps(val, ensure_ascii=False).lower()
            if needle in full_key.lower() or needle in serialized:
                matches.append(
                    {
                        "key": full_key.removeprefix(f"{self.namespace}:"),
                        "value": val,
                    }
                )
                if len(matches) >= top_k:
                    break
        return matches
