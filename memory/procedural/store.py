import json
import logging
import os
from typing import Any, Dict, List, Optional
import httpx
import psycopg2
from psycopg2.extras import Json
from memory.procedural.playbook import Playbook, PlaybookStep

logger = logging.getLogger(__name__)

class ProceduralMemoryStore:
    """Gestiona el almacenamiento de la memoria procedimental.
    Utiliza Redis para almacenamiento rápido de recuperación reciente y PostgreSQL con soporte pgvector para almacenamiento y búsqueda a largo plazo."""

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
        """Inicializa las tablas base en PostgreSQL para la memoria procedimental."""
        conn = self._get_db_connection()
        cur = conn.cursor()
        try:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS playbooks (
                    playbook_id TEXT PRIMARY KEY,
                    title TEXT,
                    description TEXT,
                    category TEXT,
                    steps JSONB,
                    tags JSONB,
                    created_at TIMESTAMP WITH TIME ZONE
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

    async def save_playbook(self, playbook: Playbook) -> None:
        """Guarda un playbook en Redis y PostgreSQL."""
        # 1. Guardar en Redis (Corto Plazo / Caché)
        redis_key = f"playbook:{playbook.playbook_id}"
        await self._redis_call("SET", redis_key, playbook.model_dump_json())
        
        # 2. Guardar en PostgreSQL (Largo Plazo)
        conn = self._get_db_connection()
        cur = conn.cursor()
        try:
            cur.execute("""
                INSERT INTO playbooks (playbook_id, title, description, category, steps, tags, created_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (playbook_id) DO UPDATE 
                SET title = EXCLUDED.title, 
                    description = EXCLUDED.description, 
                    steps = EXCLUDED.steps, 
                    tags = EXCLUDED.tags;
            """, (
                playbook.playbook_id,
                playbook.title,
                playbook.description,
                playbook.category,
                Json([step.model_dump() for step in playbook.steps]),
                Json(playbook.tags),
                playbook.created_at
            ))
            conn.commit()
        except Exception as e:
            conn.rollback()
            raise e
        finally:
            cur.close()
            conn.close()

    async def get_playbook(self, playbook_id: str) -> Optional[Playbook]:
        """Recupera un playbook por su ID."""
        # 1. Intentar obtener de Redis
        redis_key = f"playbook:{playbook_id}"
        cached_data = await self._redis_call("GET", redis_key)
        
        if cached_data:
            try:
                return Playbook.model_validate_json(cached_data)
            except Exception as e:
                logger.error(f"Error al parsear playbook desde caché: {e}")
        
        # 2. Si no está en caché o falla, buscar en PostgreSQL
        conn = self._get_db_connection()
        cur = conn.cursor()
        try:
            cur.execute("""
                SELECT playbook_id, title, description, category, steps, tags, created_at 
                FROM playbooks 
                WHERE playbook_id = %s;
            """, (playbook_id,))
            
            row = cur.fetchone()
            if row:
                playbook = Playbook(
                    playbook_id=row[0],
                    title=row[1],
                    description=row[2],
                    category=row[3],
                    steps=[PlaybookStep(**step) for step in row[4]],
                    tags=row[5],
                    created_at=row[6]
                )
                
                # Sincronizar de nuevo en caché si se encontró en BD
                await self._redis_call("SET", redis_key, playbook.model_dump_json())
                
                return playbook
            return None
        except Exception as e:
            logger.error(f"Error al recuperar playbook desde BD: {e}")
            return None
        finally:
            cur.close()
            conn.close()
