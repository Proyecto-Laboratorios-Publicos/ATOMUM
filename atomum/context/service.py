from __future__ import annotations

import hashlib
import json
import logging
from typing import Any, Dict, List, Optional

import httpx

from atomum.interfaces.context import ContextStore
from config.settings import settings

__all__ = ["ContextService"]

logger = logging.getLogger(__name__)

DEFAULT_MAX_LOG_TEXT_CHARS = 320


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


def _truncate_text(text: Any, max_chars: int = DEFAULT_MAX_LOG_TEXT_CHARS) -> str:
    """Normaliza espacios y acota textos largos para evitar bitácoras infladas o truncadas."""
    cleaned = " ".join(str(text or "").replace("\x00", "").split())
    limit = max(32, int(max_chars))
    if len(cleaned) <= limit:
        return cleaned
    return f"{cleaned[: limit - 1].rstrip()}…"


class ContextService(ContextStore):
    """Almacén asíncrono de contexto respaldado por Upstash Redis REST con fallback local."""

    def __init__(self, namespace: str = "atomum:context") -> None:
        self.redis_url: Optional[str] = (
            settings.UPSTASH_REDIS_REST_URL.strip()
            if getattr(settings, "UPSTASH_REDIS_REST_URL", None)
            else None
        )
        self.redis_token: str = _resolve_token(
            getattr(settings, "UPSTASH_REDIS_REST_TOKEN", None)
        )
        self.namespace: str = (namespace or "atomum:context").strip(":")
        self._fallback_cache: Dict[str, Any] = {}
        self._warned_missing_creds: bool = False
        self._http_client: Optional[httpx.AsyncClient] = None

    def _get_http_client(self) -> httpx.AsyncClient:
        if self._http_client is None or self._http_client.is_closed:
            self._http_client = httpx.AsyncClient(timeout=10.0)
        return self._http_client

    async def aclose(self) -> None:
        """Cierra el cliente HTTP subyacente si está abierto."""
        if self._http_client is not None and not self._http_client.is_closed:
            await self._http_client.aclose()
        self._http_client = None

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
            client = self._get_http_client()
            response = await client.post(url, headers=headers, json=payload)
            response.raise_for_status()
            data = response.json()
            return data.get("result") if isinstance(data, dict) else data
        except httpx.HTTPStatusError as exc:
            status_code = exc.response.status_code if exc.response is not None else "unknown"
            logger.error(
                "Error HTTP %s en Redis REST API (%s): %s",
                status_code,
                url,
                exc,
            )
            return None
        except Exception as exc:
            logger.error("Error en llamada a Redis REST API (%s): %s", url, exc)
            return None

    async def get(self, key: str) -> Any:
        """Recupera un valor del almacén de contexto según su clave."""
        clean_key = str(key).strip()
        redis_key = f"{self.namespace}:{clean_key}"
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
        clean_key = str(key).strip()
        redis_key = f"{self.namespace}:{clean_key}"
        self._fallback_cache[redis_key] = value
        serialized_value = json.dumps(value, ensure_ascii=False, default=str)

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
        prefix = f"{self.namespace}:"
        for full_key, val in self._fallback_cache.items():
            serialized = json.dumps(val, ensure_ascii=False, default=str).lower()
            if needle in full_key.lower() or needle in serialized:
                matches.append(
                    {
                        "key": full_key.removeprefix(prefix),
                        "value": val,
                    }
                )
                if len(matches) >= top_k:
                    break
        return matches

    @staticmethod
    def _compute_chain_hash(entry: Dict[str, Any]) -> str:
        payload = json.dumps(
            {
                "event_type": entry.get("event_type"),
                "summary": entry.get("summary"),
                "text_sha256": entry.get("text_sha256"),
                "prev_hash": entry.get("prev_hash"),
                "timestamp": entry.get("timestamp"),
            },
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    async def append_chained_event(
        self,
        chain_key: str,
        event_type: str,
        message: str,
        timestamp: str,
        max_chars: int = DEFAULT_MAX_LOG_TEXT_CHARS,
    ) -> Dict[str, Any]:
        """Agrega un evento acotado y encadenado con SHA-256 al historial de contexto."""
        existing = await self.get(chain_key)
        chain: List[Dict[str, Any]] = list(existing) if isinstance(existing, list) else []
        prev_hash = (
            str(chain[-1].get("record_sha256"))
            if chain and isinstance(chain[-1], dict) and chain[-1].get("record_sha256")
            else "GENESIS"
        )

        raw_str = str(message or "")
        text_sha256 = hashlib.sha256(raw_str.encode("utf-8")).hexdigest()
        bounded_summary = _truncate_text(raw_str, max_chars=max_chars)

        record: Dict[str, Any] = {
            "event_type": str(event_type or "EVENT").strip().upper(),
            "summary": bounded_summary,
            "text_sha256": text_sha256,
            "timestamp": timestamp,
            "prev_hash": prev_hash,
        }
        record["record_sha256"] = self._compute_chain_hash(record)
        chain.append(record)
        await self.set(chain_key, chain)
        return record

    async def verify_chain(self, chain_key: str) -> tuple[bool, int]:
        """Verifica la integridad SHA-256 de una cadena almacenada en el contexto."""
        existing = await self.get(chain_key)
        if not isinstance(existing, list) or not existing:
            return True, 0

        expected_prev = "GENESIS"
        verified = 0
        for entry in existing:
            if not isinstance(entry, dict):
                return False, verified
            if entry.get("prev_hash") != expected_prev:
                return False, verified
            stored_hash = entry.get("record_sha256")
            if not isinstance(stored_hash, str) or not stored_hash:
                return False, verified
            if self._compute_chain_hash(entry) != stored_hash:
                return False, verified
            expected_prev = stored_hash
            verified += 1

        return True, verified
