import os
from dataclasses import dataclass

@dataclass
class AtomumConfig:
    groq_api_key: str = os.getenv("GROQ_API_KEY", "")
    default_model: str = os.getenv("ATOMUM_DEFAULT_MODEL", "openai/gpt-oss-120b")
    environment: str = os.getenv("ATOMUM_ENV", "production")

    # Configuraciones de Bases de Datos
    database_url: str = os.getenv("DATABASE_URL", "postgresql://postgres:postgres@localhost:5432/atomum_db")
    
    # Configuración para Upstash Redis REST
    upstash_redis_rest_url: str = os.getenv("UPSTASH_REDIS_REST_URL", "")
    upstash_redis_rest_token: str = os.getenv("UPSTASH_REDIS_REST_TOKEN", "")

    def validate(self) -> None:
        if not self.groq_api_key:
            raise ValueError("Falta configurar GROQ_API_KEY en los secretos de Streamlit o variables de entorno.")
        if not self.database_url:
            raise ValueError("Falta configurar DATABASE_URL en las variables de entorno.")
        if not self.upstash_redis_rest_url or not self.upstash_redis_rest_token:
            raise ValueError("Falta configurar las credenciales de Upstash Redis REST en las variables de entorno.")

settings = AtomumConfig()
