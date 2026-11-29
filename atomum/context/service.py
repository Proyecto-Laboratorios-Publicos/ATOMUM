import json
import logging
import os
from typing import Any, Dict, List, Optional
import redis.asyncio as redis
from atomum.interfaces.context import ContextStore

logger = logging.getLogger(__name__)

class ContextService(ContextStore):
    def __init__(self) -> None:
        # Configuración de Redis para persistencia de contexto rápido
        self.redis_client = redis.Redis(
            host=os.getenv("REDIS_HOST", "localhost"),
            port=int(os.getenv("REDIS_PORT", "6379")),
            db=0,
            decode_responses=True
        )
        self.namespace = "atomum:context"

    async def get(self, key: str) -> Any:
        """Recupera un valor del almacén de contexto según su clave."""
        value = await self.redis_client.get(f"{self.namespace}:{key}")
        if value:
            return json.loads(value)
        return None

    async def set(self, key: str, value: Any, ttl: Optional[int] = None) -> None:
        """Establece un valor en el almacén de contexto."""
        serialized_value = json.dumps(value)
        if ttl:
            await self.redis_client.setex(f"{self.namespace}:{key}", ttl, serialized_value)
        else:
            await self.redis_client.set(f"{self.namespace}:{key}", serialized_value)

    async def search(self, query: str, top_k: int = 5) -> List[Dict[str, Any]]:
        """Realiza una búsqueda básica por coincidencia de texto dentro del contexto."""
        results = []
        keys = await self.redis_client.keys(f"{self.namespace}:*")
        for key in keys:
            val = await self.redis_client.get(key)
            if val:
                val_dict = json.loads(val)
                raw_key = key.split(":")[-1]
                if query.lower() in str(raw_key).lower() or query.lower() in str(val_dict).lower():
                    results.append({"key": raw_key, "value": val_dict})
                    if len(results) >= top_k:
                        break
        return results
