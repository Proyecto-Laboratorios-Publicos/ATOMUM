from __future__ import annotations
from typing import Optional
from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    # Claves sensibles protegidas con SecretStr; opcionales para evitar bloqueos en el arranque
    GEMINI_API_KEY: Optional[SecretStr] = Field(
        default=None,
        description="Clave de API oficial para el motor GEMINI",
    )
    MODEL_NAME: str = Field(
        default="gemini-3.5-flash-lite",
        description="Modelo LLM predeterminado",
    )
    
    # Parámetros operativos del núcleo
    DEBUG_MODE: bool = Field(
        default=False,
        description="Activa el modo de registro extendido",
    )
    MAX_TOKENS: int = Field(
        default=16384,
        gt=0,
        description="Límite máximo de tokens por respuesta",
    )
    
    # Configuración de base de datos en la nube (Redis)
    UPSTASH_REDIS_REST_URL: Optional[str] = Field(
        default=None,
        description="Endpoint de la base de datos Redis desde secretos de GitHub",
    )
    UPSTASH_REDIS_REST_TOKEN: Optional[SecretStr] = Field(
        default=None,
        description="Token de autenticación para Redis desde secretos de GitHub",
    )
    
    # Configuración de base de datos PostgreSQL
    POSTGRES_DATABASE_URL: Optional[SecretStr] = Field(
        default=None,
        description="URL de conexión para la base de datos PostgreSQL",
    )
    
    model_config = SettingsConfigDict(
        env_prefix="ATOMUM_",
        case_sensitive=True,
        extra="ignore"
    )
    ENV: str = Field(
        default="development", 
        description="Entorno de ejecución del sistema"
    )
    
    GH_TOKEN: Optional[SecretStr] = Field(
        default=None, 
        description="Token de autenticación para GitHub"
    )

    @field_validator("GEMINI_API_KEY", mode="before")
    @classmethod
    def normalize_empty_api_key(cls, v: object) -> object:
        if isinstance(v, str) and not v.strip():
            return None
        return v

settings = Settings()
