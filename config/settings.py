from __future__ import annotations

import os
from typing import Optional
from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _sync_streamlit_secrets() -> None:
    """Inyecta secretos de Streamlit Cloud en os.environ antes de instanciar Settings."""
    keys = (
        "GEMINI_API_KEY",
        "GH_TOKEN",
        "MODEL_NAME",
        "POSTGRES_DATABASE_URL",
        "UPSTASH_REDIS_REST_URL",
        "UPSTASH_REDIS_REST_TOKEN",
    )
    try:
        import streamlit as st

        for k in keys:
            if not os.getenv(k) and k in st.secrets:
                val = st.secrets[k]
                if val is not None and str(val).strip():
                    os.environ[k] = str(val).strip()
    except Exception:
        pass


_sync_streamlit_secrets()


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    # Claves sensibles protegidas con SecretStr
    GEMINI_API_KEY: Optional[SecretStr] = Field(
        default=None,
        description="Clave de API oficial para el motor GEMINI",
    )
    GH_TOKEN: Optional[SecretStr] = Field(
        default=None,
        description="Token de autenticación para GitHub",
    )

    # Parámetros operativos del núcleo
    MODEL_NAME: str = Field(
        default="gemini-3.5-flash-lite",
        description="Modelo LLM predeterminado",
    )
    ENV: str = Field(
        default="development",
        description="Entorno de ejecución del sistema",
    )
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
        description="Endpoint de la base de datos Redis",
    )
    UPSTASH_REDIS_REST_TOKEN: Optional[SecretStr] = Field(
        default=None,
        description="Token de autenticación para Redis",
    )

    # Configuración de base de datos PostgreSQL
    POSTGRES_DATABASE_URL: Optional[str] = Field(
        default=None,
        description="URL de conexión para la base de datos PostgreSQL",
    )

    @field_validator(
        "GEMINI_API_KEY",
        "GH_TOKEN",
        "UPSTASH_REDIS_REST_URL",
        "UPSTASH_REDIS_REST_TOKEN",
        "POSTGRES_DATABASE_URL",
        mode="before",
    )
    @classmethod
    def normalize_empty_strings(cls, v: object) -> object:
        if isinstance(v, str):
            stripped = v.strip()
            return stripped if stripped else None
        return v


settings = Settings()
