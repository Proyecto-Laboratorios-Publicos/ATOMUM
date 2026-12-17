from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Optional, Union

from core.governance import ActionImpact, GovernanceController
from core.guardrails import (
    EmergencyHaltViolation,
    GuardrailViolation,
    ScopeViolation,
    enforce_policy,
)

__all__ = ["FileTools"]

logger = logging.getLogger("atomum.skills.files")
DEFAULT_MAX_FILE_BYTES = 5 * 1024 * 1024  # 5 MB


class FileTools:
    """Herramientas seguras de lectura y escritura de archivos dentro del workspace de ATOMUM."""

    PROTECTED_FILES: set[str] = {
        "CONSTITUTION.md",
        ".env",
        "LICENSE",
    }
    PROTECTED_PREFIXES: tuple[str, ...] = (
        ".github/workflows/",
        ".git/",
    )

    def __init__(
        self,
        base_dir: Union[str, Path] = ".",
        governance: Optional[GovernanceController] = None,
        actor_name: str = "FileTools",
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    ) -> None:
        self.base_dir_path: Path = Path(base_dir).resolve()
        self.base_dir: str = str(self.base_dir_path)
        self.governance: Optional[GovernanceController] = governance
        self.actor_name: str = actor_name
        try:
            parsed_limit = int(max_file_bytes)
        except (OverflowError, TypeError, ValueError):
            parsed_limit = DEFAULT_MAX_FILE_BYTES
        self.max_file_bytes: int = (
            parsed_limit if parsed_limit > 0 else DEFAULT_MAX_FILE_BYTES
        )
        logger.info("Herramientas de manipulación de archivos inicializadas en '%s'.", self.base_dir)

    def _get_safe_path(self, file_path: Union[str, Path]) -> Path:
        """Garantiza que la ruta resuelta (incluyendo symlinks) permanezca dentro de base_dir."""
        if file_path is None or not str(file_path).strip():
            raise ValueError("La ruta del archivo está vacía.")

        raw_path = Path(file_path)
        candidate = raw_path if raw_path.is_absolute() else (self.base_dir_path / raw_path)
        resolved = candidate.resolve()

        if not resolved.is_relative_to(self.base_dir_path):
            raise ValueError(f"Acceso denegado fuera del workspace: '{file_path}'")

        return resolved

    def _is_protected(self, file_path: Union[str, Path]) -> bool:
        """Verifica si el archivo o su ruta resuelta está protegido por reglas constitucionales."""
        if file_path is None:
            return True

        norm_str = str(file_path).replace("\\", "/").strip()
        while norm_str.startswith("./"):
            norm_str = norm_str[2:]

        if norm_str in self.PROTECTED_FILES or Path(norm_str).name in self.PROTECTED_FILES:
            return True
        if any(norm_str.startswith(prefix) for prefix in self.PROTECTED_PREFIXES):
            return True

        try:
            resolved = self._get_safe_path(file_path)
            if resolved.name in self.PROTECTED_FILES:
                return True
            if resolved.is_relative_to(self.base_dir_path):
                rel_posix = resolved.relative_to(self.base_dir_path).as_posix()
                if rel_posix in self.PROTECTED_FILES:
                    return True
                if any(rel_posix.startswith(prefix) for prefix in self.PROTECTED_PREFIXES):
                    return True
        except ValueError:
            return True

        return False

    @enforce_policy(impact=ActionImpact.READ_ONLY, action_name="read_text_file")
    def read_text_file(self, file_path: Union[str, Path]) -> Optional[str]:
        """Lee un archivo de texto de forma segura dentro del workspace."""
        try:
            safe_path = self._get_safe_path(file_path)
        except ValueError as e:
            logger.warning("Guardrail bloqueó lectura fuera del workspace: %s", e)
            return None

        if not safe_path.exists() or not safe_path.is_file():
            logger.warning("El archivo '%s' no existe o no es un archivo regular.", file_path)
            return None

        try:
            file_size = safe_path.stat().st_size
            if file_size > self.max_file_bytes:
                logger.warning(
                    "El archivo '%s' excede el límite permitido (%d > %d bytes).",
                    file_path,
                    file_size,
                    self.max_file_bytes,
                )
                return None

            content = safe_path.read_text(encoding="utf-8")
            logger.info("Archivo de texto leído: '%s'", file_path)
            return content
        except (GuardrailViolation, ScopeViolation, EmergencyHaltViolation):
            raise
        except Exception as e:
            logger.error("No se pudo leer el archivo '%s': %s", file_path, e)
            return None

    @enforce_policy(impact=ActionImpact.WRITE_ACTION, action_name="write_text_file")
    def write_text_file(self, file_path: Union[str, Path], content: str) -> bool:
        """Escribe o sobrescribe un archivo de texto respetando archivos protegidos."""
        if self._is_protected(file_path):
            logger.warning(
                "Escritura bloqueada sobre archivo protegido: '%s'",
                file_path,
            )
            return False

        if not isinstance(content, str):
            logger.warning("El contenido para '%s' debe ser una cadena de texto.", file_path)
            return False

        try:
            safe_path = self._get_safe_path(file_path)
            if self._is_protected(safe_path):
                logger.warning(
                    "Escritura bloqueada sobre ruta resuelta protegida: '%s'",
                    safe_path,
                )
                return False

            safe_path.parent.mkdir(parents=True, exist_ok=True)
            safe_path.write_text(content, encoding="utf-8")
            logger.info("Archivo escrito con éxito: '%s'", file_path)
            return True
        except (GuardrailViolation, ScopeViolation, EmergencyHaltViolation):
            raise
        except Exception as e:
            logger.error("No se pudo escribir el archivo '%s': %s", file_path, e)
            return False

    @enforce_policy(impact=ActionImpact.READ_ONLY, action_name="read_json_file")
    def read_json_file(self, file_path: Union[str, Path]) -> Optional[Any]:
        """Lee y deserializa un archivo JSON de forma segura."""
        content = self.read_text_file(file_path)
        if content is None:
            return None
        try:
            data = json.loads(content)
            logger.info("JSON parseado correctamente desde '%s'", file_path)
            return data
        except json.JSONDecodeError as e:
            logger.error(
                "El archivo '%s' tiene un formato JSON inválido: %s",
                file_path,
                e,
            )
            return None

    @enforce_policy(impact=ActionImpact.WRITE_ACTION, action_name="write_json_file")
    def write_json_file(self, file_path: Union[str, Path], data: Any) -> bool:
        """Serializa y escribe un objeto de Python en formato JSON estructurado."""
        try:
            json_str = json.dumps(data, indent=4, ensure_ascii=False, default=str)
            return self.write_text_file(file_path, json_str)
        except Exception as e:
            logger.error("No se pudo serializar los datos a JSON para '%s': %s", file_path, e)
            return False
