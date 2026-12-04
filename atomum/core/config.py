import os
from dataclasses import dataclass
from config.settings import settings

@dataclass
class AtomumConfig:
    gemini_api_key: str = settings.GEMINI_API_KEY
    environment: str = settings.ATOMUM_ENV

    # Configuraciones de Bases de Datos
    database_url: str = settings.POSTGRES_DATABASE_URL

    # Configuración para Upstash Redis REST
    upstash_redis_rest_url: str = settings.UPSTASH_REDIS_REST_URL
    upstash_redis_rest_token: str = settings.UPSTASH_REDIS_REST_TOKEN

    def validate(self) -> None:
        if not self.gemini_api_key:
            raise ValueError("Falta configurar GEMINI_API_KEY en los secretos de Streamlit o variables de entorno.")
        if not self.database_url:
            raise ValueError("Falta configurar DATABASE_URL en las variables de entorno.")
        if not self.upstash_redis_rest_url or not self.upstash_redis_rest_token:
            raise ValueError("Falta configurar las credenciales de Upstash Redis REST en las variables de entorno.")

settings = AtomumConfig()
