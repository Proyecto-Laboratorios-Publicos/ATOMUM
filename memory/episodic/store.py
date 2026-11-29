from __future__ import annotations
import json
import os
import psycopg2
from psycopg2.extras import Json
from typing import Any, Dict, List, Optional
from uuid import UUID
import httpx
from datetime import datetime
from memory.episodic.models import EpisodicEvent
import logging

logger = logging.getLogger(__name__)

class EpisodicMemoryStore:
    """Implementación de almacenamiento para la memoria episódica usando Redis y PostgreSQL."""
    
    def __init__(self, namespace: str = "episodic_memory") -> None:
        # Configuración para Upstash Redis vía REST
        self.redis_url = os.getenv("UPSTASH_REDIS_REST_URL")
        self.redis_token = os.getenv("UPSTASH_REDIS_REST_TOKEN")
        
        self.namespace = namespace
        # Configuración de PostgreSQL
        self.db_url = os.getenv("DATABASE_URL", "postgresql://postgres:postgres@localhost:5432/atomum_db")
        self._init_db()

    def _get_db_connection(self) -> Any:
        return psycopg2.connect(self.db_url)

    def _init_db(self) -> None:
        """Inicializa la tabla base en PostgreSQL para eventos episódicos."""
        conn = self._get_db_connection()
        cur = conn.cursor()
        try:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS episodic_events (
                    event_id TEXT PRIMARY KEY,
                    timestamp TIMESTAMP WITH TIME ZONE,
                    agent_role TEXT,
                    action TEXT,
                    inputs JSONB,
                    outputs JSONB,
                    result_status TEXT,
                    metadata JSONB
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

    def _get_key(self, event_id: UUID | str) -> str:
        return f"{self.namespace}:event:{event_id}"

    def _get_index_key(self) -> str:
        return f"{self.namespace}:index"

    async def save_event(self, event: EpisodicEvent) -> bool:
        """Guarda un evento en la memoria episódica en Redis y PostgreSQL."""
        conn = None
        cur = None
        try:
            # 1. Guardar en Redis como caché usando REST API
            redis_key = self._get_key(event.event_id)
            await self._redis_call("SET", redis_key, event.model_dump_json())
            await self._redis_call("ZADD", self._get_index_key(), event.timestamp.timestamp(), str(event.event_id))
            
            # 2. Guardar en PostgreSQL
            conn = self._get_db_connection()
            cur = conn.cursor()
            cur.execute("""
                INSERT INTO episodic_events (event_id, timestamp, agent_role, action, inputs, outputs, result_status, metadata)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s);
            """, (
                str(event.event_id),
                event.timestamp,
                event.agent_role,
                event.action,
                Json(event.inputs),
                Json(event.outputs),
                event.result_status,
                Json(event.metadata)
            ))
            conn.commit()
            return True
        except Exception as e:
            if conn:
                conn.rollback()
            logger.error(f"Error al guardar evento episódico: {e}")
            return False
        finally:
            if cur:
                cur.close()
            if conn:
                conn.close()

    async def query_events(
        self, 
        agent_role: Optional[str] = None, 
        limit: int = 5
    ) -> List[EpisodicEvent]:
        """Consulta eventos recientes, opcionalmente filtrados por el rol del agente."""
        # Nota: La consulta compleja se delega a PostgreSQL por eficiencia
        try:
            conn = self._get_db_connection()
            cur = conn.cursor()
            
            query = "SELECT event_id, timestamp, agent_role, action, inputs, outputs, result_status, metadata FROM episodic_events"
            params = []
            
            if agent_role:
                query += " WHERE agent_role = %s"
                params.append(agent_role)
                
            query += " ORDER BY timestamp DESC LIMIT %s"
            params.append(limit)
            
            cur.execute(query, params)
            rows = cur.fetchall()
            
            events = []
            for row in rows:
                events.append(EpisodicEvent(
                    event_id=UUID(row[0]),
                    timestamp=row[1],
                    agent_role=row[2],
                    action=row[3],
                    inputs=row[4],
                    outputs=row[5],
                    result_status=row[6],
                    metadata=row[7]
                ))
                
            cur.close()
            conn.close()
            return events
        except Exception as e:
            logger.error(f"Error al consultar eventos episódicos: {e}")
            return []
