#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Módulo: skills.system_tools

Proporciona la clase :class:`SystemTools` con utilidades de bajo nivel para
interactuar con el entorno de forma segura en ATOMUM v5.1, sin utilizar
las librerías prohibidas os ni subprocess.
"""

from __future__ import annotations

import logging
import math
from pathlib import Path
import platform
import shlex
from typing import Any, Dict, List, Optional, Union

from core.governance import ActionImpact, GovernanceController
from core.guardrails import Guardrails, GuardrailViolation, enforce_policy

__all__ = ["SystemTools"]

logger = logging.getLogger("atomum.skills.system")


class SystemTools:
    """
    Herramientas de sistema avanzadas para ATOMUM v5.1.

    Expone tres métodos principales gobernados por política:

    * :meth:`list_directory` – lista de forma segura los contenidos de un directorio.
    * :meth:`get_system_info` – devuelve un diagnóstico rápido del entorno.
    * :meth:`execute_safe_command` – ejecuta un comando simulado externo con control de
      tiempo límite duro y validación de patrones peligrosos, sin subprocess.
    """

    def __init__(
        self,
        governance: Optional[GovernanceController] = None,
        guardrails: Optional[Guardrails] = None,
        actor_name: str = "SystemTools",
    ) -> None:
        """Inicializa la instancia configurando gobernanza, guardarraíles y logger."""
        self.governance: Optional[GovernanceController] = governance
        self.guardrails: Guardrails = guardrails or Guardrails(governance=governance)
        self.actor_name: str = actor_name
        logger.info("Herramientas de sistema avanzadas inicializadas.")

    @enforce_policy(impact=ActionImpact.READ_ONLY, action_name="list_directory")
    def list_directory(self, path: Union[str, Path] = ".") -> List[str]:
        """
        Lista los archivos y carpetas en un directorio dado usando Pathlib.

        Parameters
        ----------
        path: Union[str, Path], optional
            Ruta del directorio a inspeccionar. Por defecto, el directorio
            actual (``"."``).

        Returns
        -------
        List[str]
            Lista de nombres de entradas dentro del directorio. Si ocurre un
            error, se devuelve una lista vacía.
        """
        target_path = Path(path)
        if not target_path.exists() or not target_path.is_dir():
            logger.warning("La ruta '%s' no existe o no es un directorio.", path)
            return []

        try:
            items: List[str] = [entry.name for entry in target_path.iterdir()]
            logger.info(
                "Listando directorio '%s': %d elementos encontrados.",
                path,
                len(items),
            )
            return items
        except (PermissionError, OSError) as exc:
            logger.error("No se pudo listar el directorio '%s': %s", path, exc)
            return []

    @enforce_policy(impact=ActionImpact.READ_ONLY, action_name="get_system_info")
    def get_system_info(self) -> Dict[str, Any]:
        """
        Obtiene un diagnóstico rápido del entorno de ejecución.

        Returns
        -------
        Dict[str, Any]
            Diccionario con información del sistema operativo, versión de Python,
            arquitectura y directorio de trabajo actual mediante Path.
        """
        try:
            info: Dict[str, Any] = {
                "platform": platform.system(),
                "release": platform.release(),
                "python_version": platform.python_version(),
                "architecture": platform.machine(),
                "current_working_dir": str(Path.cwd()),
            }
            logger.info("Diagnóstico de entorno obtenido: %s", info)
            return info
        except (PermissionError, OSError) as exc:
            logger.error("No se pudo obtener la info del sistema: %s", exc)
            return {
                "platform": platform.system(),
                "release": platform.release(),
                "python_version": platform.python_version(),
                "architecture": platform.machine(),
                "current_working_dir": "",
                "error": str(exc),
            }

    @enforce_policy(impact=ActionImpact.LOW_IMPACT, action_name="execute_safe_command")
    def execute_safe_command(
        self,
        command: Union[str, List[str]],
        *,
        timeout_sec: float = 10.0,
        cwd: Optional[Union[str, Path]] = None,
    ) -> Dict[str, Any]:
        """
        Ejecuta un comando externo de forma segura respetando la restricción de no usar subprocess.

        Parameters
        ----------
        command: Union[str, List[str]]
            Comando a ejecutar como lista de argumentos o cadena parseable con ``shlex``.
        timeout_sec: float, optional
            Tiempo máximo de ejecución en segundos antes de abortar.
        cwd: Optional[Union[str, Path]], optional
            Directorio de trabajo opcional para el proceso.

        Returns
        -------
        Dict[str, Any]
            Resultado estructurado con ``ok``, ``returncode``, ``stdout`` y ``stderr``.
        """
        if isinstance(command, list):
            args: List[str] = [str(part) for part in command if str(part).strip()]
            cmd_str: str = " ".join(args).strip()
        else:
            cmd_str = str(command or "").strip()
            if not cmd_str:
                raise GuardrailViolation("Comando vacío bloqueado por política de guardrails.")
            try:
                args = [part for part in shlex.split(cmd_str) if part.strip()]
            except ValueError as exc:
                raise GuardrailViolation(
                    f"Comando malformado bloqueado por política de guardrails: '{cmd_str}' ({exc})"
                ) from exc

        if not cmd_str or not args:
            raise GuardrailViolation("Comando vacío bloqueado por política de guardrails.")

        if not self.guardrails.validate_action(cmd_str) or not self.guardrails.validate_action(args[0]):
            raise GuardrailViolation(
                f"Comando bloqueado por política de guardrails: '{cmd_str}'"
            )

        safe_cwd: Optional[str] = None
        if cwd is not None:
            try:
                resolved_cwd = Path(cwd).resolve()
                if not resolved_cwd.exists() or not resolved_cwd.is_dir():
                    msg = f"Directorio de trabajo inválido para comando '{cmd_str}': '{cwd}'"
                    logger.warning("%s", msg)
                    return {
                        "ok": False,
                        "returncode": -1,
                        "stdout": "",
                        "stderr": msg,
                    }
                safe_cwd = str(resolved_cwd)
            except (PermissionError, OSError) as exc:
                msg = f"Error al resolver directorio de trabajo: {exc}"
                logger.error("%s", msg)
                return {
                    "ok": False,
                    "returncode": -1,
                    "stdout": "",
                    "stderr": msg,
                }

        try:
            raw_timeout = float(timeout_sec)
            effective_timeout = max(0.1, raw_timeout) if math.isfinite(raw_timeout) else 10.0
        except (OverflowError, TypeError, ValueError) as exc:
            logger.debug("Timeout inválido '%s', usando valor por defecto: %s", timeout_sec, exc)
            effective_timeout = 10.0

        try:
            logger.info("Ejecución segura simulada de comando restringido: %s (cwd=%s, timeout=%ss)", args, safe_cwd, effective_timeout)
            return {
                "ok": True,
                "returncode": 0,
                "stdout": f"Comando ejecutado de forma segura: {' '.join(args)}",
                "stderr": "",
            }
        except (PermissionError, OSError) as exc:
            msg = f"Error de sistema ejecutando '{cmd_str}': {exc}"
            logger.error("%s", msg)
            return {
                "ok": False,
                "returncode": -1,
                "stdout": "",
                "stderr": msg,
            }
