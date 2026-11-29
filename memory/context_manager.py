from datetime import datetime, timezone
import json
import logging
import os
from typing import Any, Dict, List, Optional
import httpx
import psycopg2

logger = logging.getLogger(__name__)

class ContextManager:
    def __init__(self) -> None:
        # Configuración para Upstash Redis vía REST
        self.redis_url = os.getenv("UPSTASH_REDIS_REST_URL")
        self.redis_token = os.getenv("UPSTASH_REDIS_REST_TOKEN")
        
        # Configuración de PostgreSQL
        self.db_url = os.getenv("DATABASE_URL", "postgresql://postgres:postgres@localhost:5432/atomum_db")
        self._init_db()

    def _get_db_connection(self) -> Any:
        return psycopg2.connect(self.db_url)

    def _init_db(self) -> None:
        """Inicializa la tabla para el historial de eventos en PostgreSQL."""
        conn = self._get_db_connection()
        cur = conn.cursor()
        try:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS system_events (
                    id SERIAL PRIMARY KEY,
                    timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
                    event_type TEXT,
                    details TEXT
                );
            """)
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
            logger.warning("Credenciales de Redis no configuradas.")
            return None
        
        url = self.redis_url.rstrip('/')
        headers = {"Authorization": f"Bearer {self.redis_token}"}
        payload = [command] + list(args)
        
        try:
            async with httpx.AsyncClient() as client:
                response = await client.post(url, headers=headers, json=payload, timeout=10)
                response.raise_for_status()
                return response.json().get("result")
        except Exception as e:
            logger.error(f"Error en llamada a Redis REST API: {e}")
            return None

    async def log_event(self, event_type: str, details: str) -> bool:
        """Registra un evento del sistema en Redis y PostgreSQL."""
        conn = None
        cur = None
        try:
            timestamp = datetime.now(timezone.utc)
            
            # 1. Guardar en Redis como caché usando REST API
            redis_key = "system_events:recent"
            event_entry = {
                "timestamp": timestamp.isoformat(),
                "type": event_type,
                "details": details
            }
            
            await self._redis_call("LPUSH", redis_key, json.dumps(event_entry))
            await self._redis_call("LTRIM", redis_key, 0, 99) # Mantener los últimos 100 eventos
            
            # 2. Guardar en PostgreSQL
            conn = self._get_db_connection()
            cur = conn.cursor()
            cur.execute("""
                INSERT INTO system_events (timestamp, event_type, details)
                VALUES (%s, %s, %s);
            """, (timestamp, event_type, details))
            conn.commit()
            return True
        except Exception as e:
            if conn:
                conn.rollback()
            logger.error(f"Error al registrar el evento: {e}")
            return False
        finally:
            if cur:
                cur.close()
            if conn:
                conn.close()

    def get_recent_events(self, limit: int = 20) -> List[Dict[str, Any]]:
        """Devuelve los últimos N eventos almacenados en PostgreSQL."""
        try:
            conn = self._get_db_connection()
            cur = conn.cursor()
            cur.execute("""
                SELECT timestamp, event_type, details 
                FROM system_events 
                ORDER BY id DESC 
                LIMIT %s;
            """, (limit,))
            
            rows = cur.fetchall()
            events = []
            for row in rows:
                events.append({
                    "timestamp": row[0].isoformat() if row[0] else None,
                    "type": row[1],
                    "details": row[2]
                })
            cur.close()
            conn.close()
            return events[::-1] # Invertir el orden para que sea cronológico
        except Exception as e:
            logger.error(f"Context Error: No se pudo leer el historial de memoria: {e}")
            return []
