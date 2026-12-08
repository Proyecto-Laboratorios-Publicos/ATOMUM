"""
memory/context_manager.py
-------------------------
Administrador de contexto y telemetría de eventos v5.1 para ATOMUM.
Soporta ejecución dual (síncrona para autonomous_loop/CLI y asíncrona para Streamlit/Async),
Upstash Redis REST, PostgreSQL cloud con SSL/reintentos y buffer local de respaldo.
"""

from __future__ import annotations

import asyncio
from collections import deque
from datetime import datetime, timezone
import json
import logging
import os
import time
from typing import Any, Deque, Dict, List, Optional
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import httpx

try:
    import psycopg2
except Exception:
    psycopg2 = None  # type: ignore[assignment]

from config.settings import settings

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
    if not raw_url or not isinstance(raw_url, str):
        return None
    cleaned = raw_url.strip()
    if not cleaned:
        return None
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


class ContextManager:
    """Gestor de historial de eventos operacionales (Redis + PostgreSQL + fallback local)."""

    REDIS_KEY = "atomum:system_events:recent"
    MAX_CACHED_EVENTS = 100

    def __init__(self) -> None:
        raw_redis_url = (
            _resolve_secret(getattr(settings, "UPSTASH_REDIS_REST_URL", None))
            or os.getenv("UPSTASH_REDIS_REST_URL", "")
        )
        self.redis_url: Optional[str] = raw_redis_url.rstrip("/") if raw_redis_url else None
        self.redis_token: str = (
            _resolve_secret(getattr(settings, "UPSTASH_REDIS_REST_TOKEN", None))
            or os.getenv("UPSTASH_REDIS_REST_TOKEN", "").strip()
        )

        raw_db_url = (
            _resolve_secret(getattr(settings, "POSTGRES_DATABASE_URL", None))
            or os.getenv("POSTGRES_DATABASE_URL", "")
            or os.getenv("DATABASE_URL", "")
        )
        self.db_url: Optional[str] = _normalize_postgres_url(raw_db_url)
        self._db_available: bool = False
        self._db_initialized: bool = False
        self._last_db_attempt: float = 0.0
        self._local_events: Deque[Dict[str, Any]] = deque(maxlen=self.MAX_CACHED_EVENTS)

        if self.db_url and psycopg2 is not None:
            self._ensure_db_ready(force=True)

    def _get_db_connection(self) -> Any:
        if not self.db_url or psycopg2 is None:
            raise RuntimeError("PostgreSQL no configurado o psycopg2 no disponible.")
        return psycopg2.connect(self.db_url, connect_timeout=8)

    def _ensure_db_ready(self, *, force: bool = False) -> bool:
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
                return True
            except Exception as exc:
                self._db_available = False
                if attempt == 0:
                    time.sleep(1.2)
                else:
                    logger.warning(
                        "⚠️ [ContextManager] PostgreSQL no disponible (%s); usando Redis/buffer local.",
                        exc,
                    )
        return False

    def _init_db(self) -> None:
        """Inicializa la tabla e índices para el historial de eventos en PostgreSQL."""
        conn = self._get_db_connection()
        cur = conn.cursor()
        try:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS system_events (
                    id SERIAL PRIMARY KEY,
                    timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
                    event_type TEXT NOT NULL,
                    details TEXT NOT NULL
                );
                """
            )
            cur.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_system_events_timestamp
                ON system_events (timestamp DESC);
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
            async with httpx.AsyncClient(timeout=8.0) as client:
                response = await client.post(self.redis_url, headers=headers, json=payload)
                response.raise_for_status()
                data = response.json()
                return data.get("result") if isinstance(data, dict) else data
        except Exception as e:
            logger.warning("Error en llamada a Redis REST API (%s): %s", command, e)
            return None

    def _redis_call_sync(self, command: str, *args: Any) -> Optional[Any]:
        """Versión síncrona para hilos sin event loop activo (CLI / autonomous_loop)."""
        if not self.redis_url or not self.redis_token:
            return None

        headers = {
            "Authorization": f"Bearer {self.redis_token}",
            "Content-Type": "application/json",
        }
        payload = [command] + list(args)

        try:
            with httpx.Client(timeout=8.0) as client:
                response = client.post(self.redis_url, headers=headers, json=payload)
                response.raise_for_status()
                data = response.json()
                return data.get("result") if isinstance(data, dict) else data
        except Exception as e:
            logger.warning("Error en llamada síncrona a Redis REST API (%s): %s", command, e)
            return None

    def _insert_event_pg(self, timestamp: datetime, event_type: str, details: str) -> bool:
        if not self._ensure_db_ready():
            return False
        conn = None
        cur = None
        try:
            conn = self._get_db_connection()
            cur = conn.cursor()
            cur.execute(
                """
                INSERT INTO system_events (timestamp, event_type, details)
                VALUES (%s, %s, %s);
                """,
                (timestamp, event_type, details),
            )
            conn.commit()
            return True
        except Exception as e:
            if conn:
                conn.rollback()
            self._db_available = False
            logger.warning("No se pudo insertar evento en PostgreSQL: %s", e)
            return False
        finally:
            if cur:
                cur.close()
            if conn:
                conn.close()

    def log_event(self, event_type: str, details: str) -> bool:
        """Registra un evento de forma síncrona (compatible con autonomous_loop.py y CLI)."""
        timestamp = datetime.now(timezone.utc)
        event_entry = {
            "timestamp": timestamp.isoformat(),
            "type": event_type,
            "details": details,
        }
        self._local_events.append(event_entry)

        # 1. Caché rápida en Upstash Redis
        serialized = json.dumps(event_entry, ensure_ascii=False)
        redis_ok = self._redis_call_sync("LPUSH", self.REDIS_KEY, serialized) is not None
        if redis_ok:
            self._redis_call_sync("LTRIM", self.REDIS_KEY, 0, self.MAX_CACHED_EVENTS - 1)

        # 2. Persistencia durable en PostgreSQL
        pg_ok = self._insert_event_pg(timestamp, event_type, details)
        return redis_ok or pg_ok or True

    async def alog_event(self, event_type: str, details: str) -> bool:
        """Registra un evento de forma asíncrona (para pipelines async en Streamlit/FastAPI)."""
        timestamp = datetime.now(timezone.utc)
        event_entry = {
            "timestamp": timestamp.isoformat(),
            "type": event_type,
            "details": details,
        }
        self._local_events.append(event_entry)

        serialized = json.dumps(event_entry, ensure_ascii=False)
        redis_res = await self._redis_call("LPUSH", self.REDIS_KEY, serialized)
        redis_ok = redis_res is not None
        if redis_ok:
            await self._redis_call("LTRIM", self.REDIS_KEY, 0, self.MAX_CACHED_EVENTS - 1)

        pg_ok = await asyncio.to_thread(self._insert_event_pg, timestamp, event_type, details)
        return redis_ok or pg_ok or True

    def get_recent_events(self, limit: int = 20) -> List[Dict[str, Any]]:
        """Devuelve los últimos N eventos en orden cronológico (PostgreSQL -> Redis -> Local)."""
        safe_limit = max(1, int(limit))

        # 1. Fuente principal: PostgreSQL
        if self._ensure_db_ready():
            try:
                conn = self._get_db_connection()
                cur = conn.cursor()
                try:
                    cur.execute(
                        """
                        SELECT timestamp, event_type, details
                        FROM system_events
                        ORDER BY id DESC
                        LIMIT %s;
                        """,
                        (safe_limit,),
                    )
                    rows = cur.fetchall()
                    events = [
                        {
                            "timestamp": row[0].isoformat() if row[0] else None,
                            "type": row[1],
                            "details": row[2],
                        }
                        for row in rows
                    ]
                    return events[::-1]
                finally:
                    cur.close()
                    conn.close()
            except Exception as e:
                self._db_available = False
                logger.warning("Context Error leyendo PostgreSQL (%s); probando Redis.", e)

        # 2. Segunda fuente: Upstash Redis
        raw_list = self._redis_call_sync("LRANGE", self.REDIS_KEY, 0, safe_limit - 1)
        if isinstance(raw_list, list) and raw_list:
            parsed_events: List[Dict[str, Any]] = []
            for item in raw_list:
                try:
                    parsed_events.append(json.loads(item) if isinstance(item, str) else item)
                except Exception:
                    continue
            if parsed_events:
                return parsed_events[::-1]

        # 3. Tercera fuente: Buffer local
        return list(self._local_events)[-safe_limit:]
