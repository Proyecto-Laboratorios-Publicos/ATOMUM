import json
import logging
from typing import Any, Dict, List, Optional
import httpx
from atomum.interfaces.context import ContextStore
from atomum.config.settings import settings 

logger = logging.getLogger(__name__)

class ContextService(ContextStore):
    def __init__ (self) -> None:
        # Configuración para Upstash Redis vía REST
        self.redis_url = settings.UPSTASH_REDIS_REST_URL
        self.redis_token = settings.UPSTASH_REDIS_REST_TOKEN
        self.namespace = "atomum:context"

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

    async def get(self, key: str) -> Any:
        """Recupera un valor del almacén de contexto según su clave."""
        redis_key = f"{self.namespace}:{key}"
        value = await self._redis_call("GET", redis_key)
        if value:
            return json.loads(value)
        return None

    async def set(self, key: str, value: Any, ttl: Optional[int] = None) -> None:
        """Establece un valor en el almacén de contexto."""
        redis_key = f"{self.namespace}:{key}"
        serialized_value = json.dumps(value)
        
        if ttl:
            await self._redis_call("SETEX", redis_key, ttl, serialized_value)
        else:
            await self._redis_call("SET", redis_key, serialized_value)

    async def search(self, query: str, top_k: int = 5) -> List[Dict[str, Any]]:
        """Búsqueda de contexto, no implementada en este servicio."""
        return []
