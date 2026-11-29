import os
from dataclasses import dataclass

@dataclass
class AtomumConfig:
    groq_api_key: str = os.getenv("GROQ_API_KEY", "")
    default_model: str = os.getenv("ATOMUM_DEFAULT_MODEL", "openai/gpt-oss-120b")
    environment: str = os.getenv("ATOMUM_ENV", "production")
    
    # Configuraciones de Bases de Datos
    database_url: str = os.getenv("DATABASE_URL", "postgresql://postgres:postgres@localhost:5432/atomum_db")
    redis_host: str = os.getenv("REDIS_HOST", "localhost")
    redis_port: int = int(os.getenv("REDIS_PORT", "6379"))

    def validate(self) -> None:
        if not self.groq_api_key:
            raise ValueError("Falta configurar GROQ_API_KEY en los secretos de Streamlit o variables de entorno.")
        if not self.database_url:
            raise ValueError("Falta configurar DATABASE_URL en las variables de entorno.")

settings = AtomumConfig()
