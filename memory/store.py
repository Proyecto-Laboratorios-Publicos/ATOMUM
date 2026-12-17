"""
memory/store.py
---------------
Gestor de persistencia transaccional v5.1 para ATOMUM (Autonomous SOC).
Optimizado para entornos serverless (Streamlit Cloud + GitHub Actions),
Upstash Redis REST, PostgreSQL cloud (Neon/Supabase con SSL y wake-up retry),
fallback local con rotación por capacidad y cifrado en reposo (ATOMUM_ENC_KEY).
"""

from __future__ import annotations

import base64
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import logging
import os
import time
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import httpx

try:
    import psycopg2
    from psycopg2.extras import Json
except Exception:
    psycopg2 = None  # type: ignore[assignment]
    Json = None  # type: ignore[assignment]

try:
    from cryptography.fernet import Fernet
except Exception:
    Fernet = None  # type: ignore[assignment]

from config.settings import settings

__all__ = ["PersistentStore"]

logger = logging.getLogger(__name__)


def _resolve_secret(raw_val: Any) -> str:
    if raw_val is None:
        return ""
    if hasattr(raw_val, "get_secret_value"):
        try:
            return str(raw_val.get_secret_value() or "").strip()
        except Exception:
            return ""
    return str(raw_val).strip()


def _normalize_postgres_url(raw_url: Optional[str]) -> Optional[str]:
    """Normaliza la URL de PostgreSQL y asegura sslmode=require en hosts remotos."""
    if not raw_url or not isinstance(raw_url, str):
        return None
    cleaned = raw_url.strip()
    if not cleaned:
        return None

    # Compatibilidad con esquemas postgres:// antiguos
    if cleaned.startswith("postgres://"):
        cleaned = "postgresql://" + cleaned[len("postgres://") :]

    try:
        parsed = urlparse(cleaned)
        host = (parsed.hostname or "").lower()
        is_local = host in ("", "localhost", "127.0.0.1", "postgres", "db")
        query_params = dict(parse_qsl(parsed.query, keep_blank_values=True))
        if not is_local and "sslmode" not in query_params:
            query_params["sslmode"] = "require"
            cleaned = urlunparse(parsed._replace(query=urlencode(query_params)))
    except Exception:
        pass

    return cleaned


def _escape_like_pattern(raw: str) -> str:
    """Escapa caracteres especiales de SQL LIKE/ILIKE."""
    return (
        raw.replace("\\", "\\\\")
        .replace("%", "\\%")
        .replace("_", "\\_")
    )


class _AtRestCipher:
    """Cifrado simétrico opcional en reposo controlado por ATOMUM_ENC_KEY."""

    PREFIX = "enc:v1:"

    def __init__(self, key_material: Optional[str] = None) -> None:
        raw_key = (
            key_material
            or _resolve_secret(getattr(settings, "ATOMUM_ENC_KEY", None))
            or os.getenv("ATOMUM_ENC_KEY")
            or ""
        ).strip()
        self._enabled = bool(raw_key)
        self._key_bytes = hashlib.sha256(raw_key.encode("utf-8")).digest() if raw_key else b""
        self._fernet = None
        if self._enabled and Fernet is not None:
            fernet_key = base64.urlsafe_b64encode(self._key_bytes)
            self._fernet = Fernet(fernet_key)

    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def mode(self) -> str:
        if not self._enabled:
            return "disabled"
        return "fernet" if self._fernet is not None else "hmac_stream"

    def _xor_stream(self, data: bytes, nonce: bytes) -> bytes:
        out = bytearray()
        counter = 0
        while len(out) < len(data):
            block = hmac.new(
                self._key_bytes,
                nonce + counter.to_bytes(4, "big"),
                hashlib.sha256,
            ).digest()
            out.extend(block)
            counter += 1
        return bytes(a ^ b for a, b in zip(data, out[: len(data)]))

    def encrypt_str(self, plaintext: str) -> str:
        if not self._enabled:
            return plaintext
        if self._fernet is not None:
            token = self._fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")
            return f"{self.PREFIX}fernet:{token}"
        nonce = os.urandom(16)
        raw = plaintext.encode("utf-8")
        ct = self._xor_stream(raw, nonce)
        mac = hmac.new(self._key_bytes, nonce + ct, hashlib.sha256).digest()
        packed = base64.urlsafe_b64encode(nonce + mac + ct).decode("ascii")
        return f"{self.PREFIX}hmac:{packed}"

    def decrypt_str(self, payload: str) -> str:
        if not isinstance(payload, str) or not payload.startswith(self.PREFIX):
            return payload
        if not self._enabled:
            raise RuntimeError(
                "Datos cifrados detectados en almacenamiento pero ATOMUM_ENC_KEY no está configurada."
            )
        body = payload[len(self.PREFIX) :]
        if body.startswith("fernet:"):
            if self._fernet is None:
                raise RuntimeError("Paquete 'cryptography' requerido para descifrar formato fernet.")
            token = body[len("fernet:") :].encode("ascii")
            return self._fernet.decrypt(token).decode("utf-8")
        if body.startswith("hmac:"):
            raw = base64.urlsafe_b64decode(body[len("hmac:") :].encode("ascii"))
            if len(raw) < 48:
                raise ValueError("Payload cifrado con formato HMAC inválido o truncado.")
            nonce, mac, ct = raw[:16], raw[16:48], raw[48:]
            expected_mac = hmac.new(self._key_bytes, nonce + ct, hashlib.sha256).digest()
            if not hmac.compare_digest(mac, expected_mac):
                raise ValueError("Integridad comprometida: HMAC inválido al descifrar registro.")
            return self._xor_stream(ct, nonce).decode("utf-8")
        return payload


class PersistentStore:
    """Gestor de persistencia transaccional para ATOMUM v5.1.

    Almacena el estado de objetivos, parches propuestos y métricas de ejecución.
    Combina Upstash Redis REST, PostgreSQL cloud (con reintento por cold-start)
    y caché local en memoria con rotación LRU.
    """

    def __init__(
        self,
        *,
        max_local_entries: int = 500,
        default_retention_hours: int = 168,
        encryption_key: Optional[str] = None,
    ) -> None:
        raw_redis_url = (
            _resolve_secret(getattr(settings, "UPSTASH_REDIS_REST_URL", None))
            or os.getenv("UPSTASH_REDIS_REST_URL", "")
        )
        self.redis_url: Optional[str] = raw_redis_url.rstrip("/") if raw_redis_url else None
        self.redis_token: str = (
            _resolve_secret(getattr(settings, "UPSTASH_REDIS_REST_TOKEN", None))
            or os.getenv("UPSTASH_REDIS_REST_TOKEN", "").strip()
        )
        self.namespace = "atomum:store"
        self.max_local_entries = max(10, max_local_entries)
        self.default_retention_hours = max(1, default_retention_hours)
        self._cipher = _AtRestCipher(encryption_key)
        self._local_store: OrderedDict[str, Dict[str, Any]] = OrderedDict()
        self._async_http_client: Optional[httpx.AsyncClient] = None

        raw_db_url = (
            _resolve_secret(getattr(settings, "POSTGRES_DATABASE_URL", None))
            or os.getenv("POSTGRES_DATABASE_URL", "")
            or os.getenv("DATABASE_URL", "")
        )
        self.db_url: Optional[str] = _normalize_postgres_url(raw_db_url)
        self._db_available: bool = False
        self._db_initialized: bool = False
        self._db_error: Optional[str] = None
        self._last_db_attempt: float = 0.0

        if self.db_url and psycopg2 is not None:
            self._ensure_db_ready(force=True)

    def _get_async_client(self) -> httpx.AsyncClient:
        if self._async_http_client is None or self._async_http_client.is_closed:
            self._async_http_client = httpx.AsyncClient(timeout=8.0)
        return self._async_http_client

    async def aclose(self) -> None:
        """Cierra de forma segura el cliente HTTP asíncrono si está abierto."""
        if self._async_http_client is not None and not self._async_http_client.is_closed:
            await self._async_http_client.aclose()
        self._async_http_client = None

    def _get_db_connection(self) -> Any:
        if not self.db_url or psycopg2 is None:
            raise RuntimeError("PostgreSQL no configurado o driver psycopg2 no disponible.")
        # connect_timeout=8 permite despertar instancias serverless en cold start (Neon/Supabase)
        return psycopg2.connect(self.db_url, connect_timeout=8)

    def _ensure_db_ready(self, *, force: bool = False) -> bool:
        """Verifica e inicializa PostgreSQL con tolerancia a cold starts serverless."""
        if not self.db_url or psycopg2 is None:
            return False
        if self._db_available and self._db_initialized:
            return True

        now = time.monotonic()
        if not force and (now - self._last_db_attempt) < 15.0:
            return False
        self._last_db_attempt = now

        for attempt in range(2):
            try:
                self._init_db()
                self._db_available = True
                self._db_initialized = True
                self._db_error = None
                return True
            except Exception as exc:
                self._db_available = False
                self._db_error = str(exc)
                if attempt == 0:
                    time.sleep(1.2)
                else:
                    logger.warning(
                        "⚠️ [PersistentStore] PostgreSQL no accesible tras reintento (%s); operando con Redis/caché local.",
                        exc,
                    )
        return False

    def _init_db(self) -> None:
        """Inicializa las tablas base e índices en PostgreSQL."""
        conn = self._get_db_connection()
        cur = conn.cursor()
        try:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS system_metadata (
                    key TEXT PRIMARY KEY,
                    value JSONB,
                    updated_at TIMESTAMPTZ DEFAULT NOW()
                );
                """
            )
            cur.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_system_metadata_updated_at
                ON system_metadata (updated_at DESC);
                """
            )
            conn.commit()
        except Exception as e:
            conn.rollback()
            raise e
        finally:
            cur.close()
            conn.close()

    async def _redis_call(self, command: str, *args: Any) -> Optional[Any]:
        """Realiza una llamada asíncrona a la API REST de Upstash Redis."""
        if not self.redis_url or not self.redis_token:
            return None

        headers = {
            "Authorization": f"Bearer {self.redis_token}",
            "Content-Type": "application/json",
        }
        payload = [command] + list(args)

        try:
            client = self._get_async_client()
            response = await client.post(self.redis_url, headers=headers, json=payload)
            response.raise_for_status()
            data = response.json()
            return data.get("result") if isinstance(data, dict) else data
        except Exception as e:
            logger.warning("Error en llamada a Redis REST API (%s): %s", command, e)
            return None

    def _rotate_local_if_needed(self) -> None:
        while len(self._local_store) > self.max_local_entries:
            self._local_store.popitem(last=False)

    @staticmethod
    def _parse_envelope_dict(raw_envelope: Any) -> Optional[Dict[str, Any]]:
        if raw_envelope is None:
            return None
        try:
            parsed = (
                json.loads(raw_envelope)
                if isinstance(raw_envelope, str)
                else raw_envelope
            )
            if isinstance(parsed, dict):
                return parsed
            return None
        except Exception:
            return None

    def _cache_local_envelope(self, full_key: str, raw_envelope: Any) -> None:
        env_dict = self._parse_envelope_dict(raw_envelope)
        if env_dict is None:
            return
        self._local_store[full_key] = env_dict
        self._local_store.move_to_end(full_key)
        self._rotate_local_if_needed()

    def _encode_envelope(self, value: Any, ttl_seconds: Optional[int] = None) -> str:
        now = datetime.now(timezone.utc)
        effective_ttl = (
            ttl_seconds
            if ttl_seconds is not None
            else int(self.default_retention_hours * 3600)
        )
        expires_at = (
            (now + timedelta(seconds=effective_ttl)).isoformat()
            if effective_ttl and effective_ttl > 0
            else None
        )
        raw_json = json.dumps(value, ensure_ascii=False, default=str)
        protected_data = self._cipher.encrypt_str(raw_json)
        envelope = {
            "updated_at": now.isoformat(),
            "expires_at": expires_at,
            "encrypted": self._cipher.enabled,
            "encryption_mode": self._cipher.mode,
            "data": protected_data,
        }
        return json.dumps(envelope, ensure_ascii=False)

    def _decode_envelope(self, raw_envelope: Any) -> Optional[Any]:
        if raw_envelope is None:
            return None
        try:
            envelope = (
                json.loads(raw_envelope)
                if isinstance(raw_envelope, str)
                else raw_envelope
            )
            if not isinstance(envelope, dict) or "data" not in envelope:
                return envelope
            expires_at = envelope.get("expires_at")
            if expires_at:
                exp_dt = datetime.fromisoformat(expires_at)
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                if datetime.now(timezone.utc) >= exp_dt:
                    return None
            decrypted_json = self._cipher.decrypt_str(envelope["data"])
            return json.loads(decrypted_json)
        except Exception as exc:
            logger.error("Error decodificando registro de PersistentStore: %s", exc)
            return None

    async def set_item(
        self,
        key: str,
        value: Any,
        ttl_seconds: Optional[int] = None,
    ) -> None:
        """Persiste un registro en caché local, Redis y PostgreSQL (si está disponible)."""
        clean_key = str(key).strip()
        if not clean_key:
            return
        full_key = f"{self.namespace}:{clean_key}"
        encoded = self._encode_envelope(value, ttl_seconds=ttl_seconds)
        envelope_dict = json.loads(encoded)

        self._cache_local_envelope(full_key, envelope_dict)

        if ttl_seconds and ttl_seconds > 0:
            await self._redis_call("SETEX", full_key, int(ttl_seconds), encoded)
        else:
            await self._redis_call("SET", full_key, encoded)

        if self._ensure_db_ready() and Json is not None:
            try:
                conn = self._get_db_connection()
                cur = conn.cursor()
                try:
                    cur.execute(
                        """
                        INSERT INTO system_metadata (key, value, updated_at)
                        VALUES (%s, %s, NOW())
                        ON CONFLICT (key) DO UPDATE
                        SET value = EXCLUDED.value, updated_at = NOW();
                        """,
                        (full_key, Json(envelope_dict)),
                    )
                    conn.commit()
                    self._db_available = True
                    self._db_error = None
                finally:
                    cur.close()
                    conn.close()
            except Exception as exc:
                self._db_available = False
                self._db_error = str(exc)
                logger.warning("No se pudo escribir '%s' en PostgreSQL: %s", clean_key, exc)

    async def get_item(self, key: str) -> Optional[Any]:
        """Recupera y descifra un registro desde caché local, Redis o PostgreSQL."""
        clean_key = str(key).strip()
        if not clean_key:
            return None
        full_key = f"{self.namespace}:{clean_key}"

        # 1. Lectura rápida en memoria local vigente
        local_env = self._local_store.get(full_key)
        if local_env is not None:
            decoded = self._decode_envelope(local_env)
            if decoded is not None:
                self._local_store.move_to_end(full_key)
                return decoded
            self._local_store.pop(full_key, None)

        # 2. Caché distribuida en Upstash Redis
        redis_raw = await self._redis_call("GET", full_key)
        if redis_raw is not None:
            decoded = self._decode_envelope(redis_raw)
            if decoded is not None:
                self._cache_local_envelope(full_key, redis_raw)
                return decoded

        # 3. Persistencia durable en PostgreSQL
        if self._ensure_db_ready():
            try:
                conn = self._get_db_connection()
                cur = conn.cursor()
                try:
                    cur.execute(
                        "SELECT value FROM system_metadata WHERE key = %s;",
                        (full_key,),
                    )
                    row = cur.fetchone()
                    if row and row[0] is not None:
                        decoded = self._decode_envelope(row[0])
                        if decoded is not None:
                            self._cache_local_envelope(full_key, row[0])
                            return decoded
                finally:
                    cur.close()
                    conn.close()
            except Exception as exc:
                self._db_available = False
                self._db_error = str(exc)
                logger.warning("No se pudo leer '%s' desde PostgreSQL: %s", clean_key, exc)

        return None

    async def list_keys(self, prefix: str = "", limit: int = 100) -> List[str]:
        """Lista claves almacenadas bajo un prefijo (útil para sincronizar UI y workers)."""
        clean_prefix = str(prefix or "")
        safe_limit = max(1, int(limit))
        escaped_prefix = _escape_like_pattern(clean_prefix)
        search_prefix = f"{self.namespace}:{escaped_prefix}%"
        strip_len = len(f"{self.namespace}:")

        if self._ensure_db_ready():
            try:
                conn = self._get_db_connection()
                cur = conn.cursor()
                try:
                    cur.execute(
                        """
                        SELECT key FROM system_metadata
                        WHERE key LIKE %s ESCAPE '\\'
                        ORDER BY updated_at DESC
                        LIMIT %s;
                        """,
                        (search_prefix, safe_limit),
                    )
                    return [row[0][strip_len:] for row in cur.fetchall() if row and row[0]]
                finally:
                    cur.close()
                    conn.close()
            except Exception as exc:
                logger.warning("No se pudieron listar claves desde PostgreSQL: %s", exc)

        local_prefix = f"{self.namespace}:{clean_prefix}"
        return [
            k[strip_len:]
            for k in reversed(self._local_store.keys())
            if k.startswith(local_prefix)
        ][:safe_limit]

    async def delete_item(self, key: str) -> None:
        """Elimina una clave de todas las capas de persistencia."""
        clean_key = str(key).strip()
        if not clean_key:
            return
        full_key = f"{self.namespace}:{clean_key}"
        self._local_store.pop(full_key, None)
        await self._redis_call("DEL", full_key)
        if self._ensure_db_ready():
            try:
                conn = self._get_db_connection()
                cur = conn.cursor()
                try:
                    cur.execute("DELETE FROM system_metadata WHERE key = %s;", (full_key,))
                    conn.commit()
                    self._db_available = True
                    self._db_error = None
                finally:
                    cur.close()
                    conn.close()
            except Exception as exc:
                self._db_available = False
                self._db_error = str(exc)
                logger.warning("No se pudo eliminar '%s' en PostgreSQL: %s", clean_key, exc)

    def purge_expired_local(self) -> int:
        """Purga registros expirados de la memoria local."""
        now = datetime.now(timezone.utc)
        expired_keys = []
        for k, env in self._local_store.items():
            if not isinstance(env, dict):
                expired_keys.append(k)
                continue
            exp = env.get("expires_at")
            if exp:
                exp_dt = datetime.fromisoformat(exp)
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                if now >= exp_dt:
                    expired_keys.append(k)
        for k in expired_keys:
            self._local_store.pop(k, None)
        return len(expired_keys)

    def purge_expired_db(self) -> int:
        """Purga filas expiradas en PostgreSQL para mantener el uso dentro de la capa gratuita."""
        if not self._ensure_db_ready():
            return 0
        try:
            conn = self._get_db_connection()
            cur = conn.cursor()
            try:
                cur.execute(
                    """
                    DELETE FROM system_metadata
                    WHERE (value->>'expires_at') IS NOT NULL
                      AND (value->>'expires_at')::timestamptz <= NOW();
                    """
                )
                deleted = cur.rowcount or 0
                conn.commit()
                return int(deleted)
            finally:
                cur.close()
                conn.close()
        except Exception as exc:
            logger.warning("No se pudieron purgar registros expirados en PostgreSQL: %s", exc)
            return 0

    def health_check(self) -> Dict[str, Any]:
        """Devuelve el estado del subsistema de persistencia para monitoreo."""
        return {
            "redis_configured": bool(self.redis_url and self.redis_token),
            "postgres_configured": bool(self.db_url),
            "postgres_available": self._db_available,
            "postgres_error": self._db_error,
            "encryption_at_rest": self._cipher.enabled,
            "encryption_mode": self._cipher.mode,
            "cryptography_available": Fernet is not None,
            "local_entries": len(self._local_store),
        }
