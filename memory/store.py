import json
import logging
from typing import Any, Dict, List, Optional
import httpx
import psycopg2
from psycopg2.extras import Json
from config.settings import settings

logger = logging.getLogger(__name__)

class PersistentStore:
    """Gestor de persistencia transaccional para ATOMUM.
    Almacena el estado de los objetivos, parches propuestos y métricas de ejecución.
    Utiliza Redis para caché y PostgreSQL para almacenamiento a largo plazo."""

    def __init__(self) -> None:
        # Configuración para Upstash Redis vía REST
        self.redis_url = settings.UPSTASH_REDIS_REST_URL
        self.redis_token = settings.UPSTASH_REDIS_REST_TOKEN
        
        # Configuración de PostgreSQL
        self.db_url = settings.POSTGRES_DATABASE_URL or "postgresql://postgres:postgres@localhost:5432/atomum_db"
        self._init_db()

    def _get_db_connection(self) -> Any:
        return psycopg2.connect(self.db_url)

    def _init_db(self) -> None:
        """Inicializa las tablas base en PostgreSQL para el registro de memoria y automejora."""
        conn = self._get_db_connection()
        cur = conn.cursor()
        try:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS system_metadata (
                    key TEXT PRIMARY KEY,
                    value JSONB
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

    # Implementá los métodos específicos de tu repositorio aquí usando await self._redis_call(...)
