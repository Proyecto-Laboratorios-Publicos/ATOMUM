"""
memory/context_manager.py
-------------------------
Administrador de contexto y telemetría de eventos v5.1 para ATOMUM.
Soporta ejecución dual (síncrona para autonomous_loop/CLI y asíncrona para Streamlit/Async),
Upstash Redis REST, PostgreSQL cloud con SSL/reintentos, edición y eliminación selectiva
de eventos, y buffer local de respaldo.
"""

from __future__ import annotations

import asyncio
from collections import deque
from datetime import datetime, timezone
import hashlib
import json
import logging
import os
import time
from typing import Any, Deque, Dict, Iterable, List, Optional, Set
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import httpx

try:
    import psycopg2
except Exception:
    psycopg2 = None  # type: ignore[assignment]

from config.settings import settings

__all__ = ["ContextManager", "DEFAULT_MAX_EVENT_DETAILS_CHARS"]

logger = logging.getLogger(__name__)

DEFAULT_MAX_EVENT_DETAILS_CHARS = 320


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


def _sanitize_details(details: Any, max_chars: int = DEFAULT_MAX_EVENT_DETAILS_CHARS) -> str:
    cleaned = " ".join(str(details or "").replace("\x00", "").split())
    limit = max(32, int(max_chars))
    if len(cleaned) <= limit:
        return cleaned
    return f"{cleaned[: limit - 1].rstrip()}…"


def _build_event_fingerprint(timestamp_iso: str, event_type: str, details: str) -> str:
    payload = f"{timestamp_iso}|{event_type}|{details}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:16]


class ContextManager:
    """Gestor de historial de eventos operacionales (Redis + PostgreSQL + fallback local)."""

    REDIS_KEY = "atomum:system_events:recent"
    MAX_CACHED_EVENTS = 100

    def __init__(self, *, max_details_chars: int = DEFAULT_MAX_EVENT_DETAILS_CHARS) -> None:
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
        self.max_details_chars = max(32, int(max_details_chars))
        self._db_available: bool = False
        self._db_initialized: bool = False
        self._last_db_attempt: float = 0.0
        self._local_events: Deque[Dict[str, Any]] = deque(maxlen=self.MAX_CACHED_EVENTS)
        self._sync_http_client: Optional[httpx.Client] = None
        self._async_http_client: Optional[httpx.AsyncClient] = None

        if self.db_url and psycopg2 is not None:
            self._ensure_db_ready(force=True)

    def _get_sync_client(self) -> httpx.Client:
        if self._sync_http_client is None or self._sync_http_client.is_closed:
            self._sync_http_client = httpx.Client(timeout=8.0)
        return self._sync_http_client

    def _get_async_client(self) -> httpx.AsyncClient:
        if self._async_http_client is None or self._async_http_client.is_closed:
            self._async_http_client = httpx.AsyncClient(timeout=8.0)
        return self._async_http_client

    def close(self) -> None:
        """Cierra de forma segura el cliente HTTP síncrono si está abierto."""
        if self._sync_http_client is not None and not self._sync_http_client.is_closed:
            self._sync_http_client.close()
        self._sync_http_client = None

    async def aclose(self) -> None:
        """Cierra de forma segura los clientes HTTP asíncrono y síncrono."""
        if self._async_http_client is not None and not self._async_http_client.is_closed:
            await self._async_http_client.aclose()
        self._async_http_client = None
        self.close()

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
            client = self._get_async_client()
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
            client = self._get_sync_client()
            response = client.post(self.redis_url, headers=headers, json=payload)
            response.raise_for_status()
            data = response.json()
            return data.get("result") if isinstance(data, dict) else data
        except Exception as e:
            logger.warning("Error en llamada síncrona a Redis REST API (%s): %s", command, e)
            return None

    def _insert_event_pg(
        self, timestamp: datetime, event_type: str, details: str
    ) -> Optional[int]:
        if not self._ensure_db_ready():
            return None
        conn = None
        cur = None
        try:
            conn = self._get_db_connection()
            cur = conn.cursor()
            cur.execute(
                """
                INSERT INTO system_events (timestamp, event_type, details)
                VALUES (%s, %s, %s)
                RETURNING id;
                """,
                (timestamp, event_type, details),
            )
            row = cur.fetchone()
            conn.commit()
            return int(row[0]) if row and row[0] is not None else None
        except Exception as e:
            if conn:
                conn.rollback()
            self._db_available = False
            logger.warning("No se pudo insertar evento en PostgreSQL: %s", e)
            return None
        finally:
            if cur:
                cur.close()
            if conn:
                conn.close()

    def _build_entry(
        self,
        timestamp: datetime,
        event_type: str,
        details: str,
        db_id: Optional[int] = None,
    ) -> Dict[str, Any]:
        ts_iso = timestamp.isoformat()
        clean_type = str(event_type or "EVENT").strip().upper()
        clean_details = _sanitize_details(details, max_chars=self.max_details_chars)
        fp = _build_event_fingerprint(ts_iso, clean_type, clean_details)
        event_id: Any = db_id if db_id is not None else f"local:{fp}"
        return {
            "id": event_id,
            "db_id": db_id,
            "fingerprint": fp,
            "timestamp": ts_iso,
            "type": clean_type,
            "details": clean_details,
        }

    def _sync_redis_from_events(self, chronological_events: List[Dict[str, Any]]) -> None:
        """Reemplaza la caché reciente de Redis con la lista ya filtrada en orden cronológico."""
        if not (self.redis_url and self.redis_token):
            return
        trimmed = chronological_events[-self.MAX_CACHED_EVENTS :]
        self._redis_call_sync("DEL", self.REDIS_KEY)
        for ev in trimmed:
            serialized = json.dumps(ev, ensure_ascii=False)
            self._redis_call_sync("LPUSH", self.REDIS_KEY, serialized)
        if trimmed:
            self._redis_call_sync("LTRIM", self.REDIS_KEY, 0, self.MAX_CACHED_EVENTS - 1)

    def log_event(self, event_type: str, details: str) -> bool:
        """Registra un evento de forma síncrona (compatible con autonomous_loop.py y CLI)."""
        timestamp = datetime.now(timezone.utc)
        clean_type = str(event_type or "EVENT").strip().upper()
        clean_details = _sanitize_details(details, max_chars=self.max_details_chars)
        db_id = self._insert_event_pg(timestamp, clean_type, clean_details)
        event_entry = self._build_entry(timestamp, clean_type, clean_details, db_id=db_id)
        self._local_events.append(event_entry)

        # 1. Caché rápida en Upstash Redis
        serialized = json.dumps(event_entry, ensure_ascii=False)
        redis_ok = self._redis_call_sync("LPUSH", self.REDIS_KEY, serialized) is not None
        if redis_ok:
            self._redis_call_sync("LTRIM", self.REDIS_KEY, 0, self.MAX_CACHED_EVENTS - 1)

        return redis_ok or (db_id is not None) or True

    async def alog_event(self, event_type: str, details: str) -> bool:
        """Registra un evento de forma asíncrona (para pipelines async en Streamlit/FastAPI)."""
        timestamp = datetime.now(timezone.utc)
        clean_type = str(event_type or "EVENT").strip().upper()
        clean_details = _sanitize_details(details, max_chars=self.max_details_chars)
        db_id = await asyncio.to_thread(
            self._insert_event_pg, timestamp, clean_type, clean_details
        )
        event_entry = self._build_entry(timestamp, clean_type, clean_details, db_id=db_id)
        self._local_events.append(event_entry)

        serialized = json.dumps(event_entry, ensure_ascii=False)
        redis_res = await self._redis_call("LPUSH", self.REDIS_KEY, serialized)
        redis_ok = redis_res is not None
        if redis_ok:
            await self._redis_call("LTRIM", self.REDIS_KEY, 0, self.MAX_CACHED_EVENTS - 1)

        return redis_ok or (db_id is not None) or True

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
                        SELECT id, timestamp, event_type, details
                        FROM system_events
                        ORDER BY id DESC
                        LIMIT %s;
                        """,
                        (safe_limit,),
                    )
                    rows = cur.fetchall()
                    events = [
                        self._build_entry(
                            row[1] if isinstance(row[1], datetime) else datetime.now(timezone.utc),
                            row[2],
                            row[3],
                            db_id=int(row[0]) if row[0] is not None else None,
                        )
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
                    obj = json.loads(item) if isinstance(item, str) else item
                    if isinstance(obj, dict):
                        ts_raw = obj.get("timestamp")
                        try:
                            ts_dt = (
                                datetime.fromisoformat(str(ts_raw).replace("Z", "+00:00"))
                                if ts_raw
                                else datetime.now(timezone.utc)
                            )
                        except ValueError:
                            ts_dt = datetime.now(timezone.utc)
                        raw_db_id = obj.get("db_id")
                        parsed_db_id = int(raw_db_id) if isinstance(raw_db_id, int) else None
                        parsed_events.append(
                            self._build_entry(
                                ts_dt,
                                obj.get("type", "EVENT"),
                                obj.get("details", ""),
                                db_id=parsed_db_id,
                            )
                        )
                except Exception:
                    continue
            if parsed_events:
                return parsed_events[::-1]

        # 3. Tercera fuente: Buffer local
        return list(self._local_events)[-safe_limit:]

    def update_event_details(
        self,
        *,
        event_id: Any = None,
        new_details: str,
        fingerprint: Optional[str] = None,
    ) -> bool:
        """Actualiza el texto de un evento puntual en PostgreSQL, Redis y buffer local."""
        clean_details = _sanitize_details(new_details, max_chars=self.max_details_chars)
        if not clean_details:
            return False

        target_db_id: Optional[int] = None
        target_fp: str = str(fingerprint or "").strip()

        if isinstance(event_id, int) and not isinstance(event_id, bool):
            target_db_id = event_id
        elif event_id is not None:
            raw_s = str(event_id).strip()
            if raw_s.isdigit():
                target_db_id = int(raw_s)
            elif raw_s.startswith("local:"):
                target_fp = target_fp or raw_s.removeprefix("local:").strip()
            elif raw_s and not target_fp:
                target_fp = raw_s

        updated_pg = False
        if target_db_id is not None and self._ensure_db_ready():
            conn = None
            cur = None
            try:
                conn = self._get_db_connection()
                cur = conn.cursor()
                cur.execute(
                    "UPDATE system_events SET details = %s WHERE id = %s;",
                    (clean_details, target_db_id),
                )
                updated_pg = bool((cur.rowcount or 0) > 0)
                conn.commit()
            except Exception as exc:
                if conn:
                    conn.rollback()
                self._db_available = False
                logger.warning("No se pudo actualizar evento en PostgreSQL: %s", exc)
            finally:
                if cur:
                    cur.close()
                if conn:
                    conn.close()

        def _matches_target(ev: Dict[str, Any]) -> bool:
            ev_db_id = ev.get("db_id")
            if target_db_id is not None and isinstance(ev_db_id, int) and ev_db_id == target_db_id:
                return True
            ev_fp = str(ev.get("fingerprint") or "").strip()
            if target_fp and ev_fp == target_fp:
                return True
            return False

        updated_local = False
        for idx, ev in enumerate(self._local_events):
            if _matches_target(ev):
                ts_iso = str(ev.get("timestamp") or datetime.now(timezone.utc).isoformat())
                ev_type = str(ev.get("type") or "EVENT")
                new_fp = _build_event_fingerprint(ts_iso, ev_type, clean_details)
                self._local_events[idx] = {
                    **ev,
                    "details": clean_details,
                    "fingerprint": new_fp,
                    "id": ev.get("db_id") if ev.get("db_id") is not None else f"local:{new_fp}",
                }
                updated_local = True

        current_events = self.get_recent_events(limit=self.MAX_CACHED_EVENTS)
        updated_redis_list = False
        rebuilt: List[Dict[str, Any]] = []
        for ev in current_events:
            if _matches_target(ev):
                ts_iso = str(ev.get("timestamp") or datetime.now(timezone.utc).isoformat())
                ev_type = str(ev.get("type") or "EVENT")
                new_fp = _build_event_fingerprint(ts_iso, ev_type, clean_details)
                rebuilt.append(
                    {
                        **ev,
                        "details": clean_details,
                        "fingerprint": new_fp,
                        "id": ev.get("db_id") if ev.get("db_id") is not None else f"local:{new_fp}",
                    }
                )
                updated_redis_list = True
            else:
                rebuilt.append(ev)

        if updated_redis_list:
            self._sync_redis_from_events(rebuilt)

        return updated_pg or updated_local or updated_redis_list

    def delete_selected_events(
        self,
        *,
        event_ids: Optional[Iterable[Any]] = None,
        fingerprints: Optional[Iterable[str]] = None,
    ) -> Dict[str, Any]:
        """Elimina selectivamente eventos elegidos por ID o fingerprint en PG, Redis y buffer local."""
        target_db_ids: Set[int] = set()
        target_fps: Set[str] = {str(fp).strip() for fp in (fingerprints or ()) if str(fp).strip()}

        for raw_id in event_ids or ():
            if isinstance(raw_id, int) and not isinstance(raw_id, bool):
                target_db_ids.add(raw_id)
            else:
                s = str(raw_id).strip()
                if s.isdigit():
                    target_db_ids.add(int(s))
                elif s.startswith("local:"):
                    target_fps.add(s.removeprefix("local:").strip())
                elif s:
                    target_fps.add(s)

        if not target_db_ids and not target_fps:
            return {"deleted_db": 0, "deleted_total_estimate": 0, "remaining_local": len(self._local_events)}

        deleted_db = 0
        if target_db_ids and self._ensure_db_ready():
            conn = None
            cur = None
            try:
                conn = self._get_db_connection()
                cur = conn.cursor()
                cur.execute(
                    "DELETE FROM system_events WHERE id = ANY(%s);",
                    (list(target_db_ids),),
                )
                deleted_db = int(cur.rowcount or 0)
                conn.commit()
            except Exception as exc:
                if conn:
                    conn.rollback()
                self._db_available = False
                logger.warning("No se pudieron eliminar eventos seleccionados en PostgreSQL: %s", exc)
            finally:
                if cur:
                    cur.close()
                if conn:
                    conn.close()

        def _should_remove(ev: Dict[str, Any]) -> bool:
            ev_db_id = ev.get("db_id")
            if isinstance(ev_db_id, int) and ev_db_id in target_db_ids:
                return True
            ev_fp = str(ev.get("fingerprint") or "").strip()
            if ev_fp and ev_fp in target_fps:
                return True
            ev_id = str(ev.get("id") or "").strip()
            if ev_id and ev_id in target_fps:
                return True
            return False

        kept_local = [ev for ev in self._local_events if not _should_remove(ev)]
        removed_local = len(self._local_events) - len(kept_local)
        self._local_events = deque(kept_local, maxlen=self.MAX_CACHED_EVENTS)

        # Sincronizar lista en Redis con los eventos vigentes
        current_after_pg = self.get_recent_events(limit=self.MAX_CACHED_EVENTS)
        remaining_after_filter = [ev for ev in current_after_pg if not _should_remove(ev)]
        self._sync_redis_from_events(remaining_after_filter)

        return {
            "deleted_db": deleted_db,
            "removed_local": removed_local,
            "remaining_events": len(remaining_after_filter),
        }
