#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Módulo: skills.system_tools

Proporciona la clase :class:`SystemTools` con utilidades de bajo nivel para
interactuar con el sistema operativo de forma segura en ATOMUM v5.0.
"""

from __future__ import annotations

import os
from pathlib import Path
import platform
import shlex
import subprocess
from typing import Any, Dict, List, Optional

from core.governance import ActionImpact, GovernanceController
from core.guardrails import Guardrails, GuardrailViolation, enforce_policy

__all__ = ["SystemTools"]


class SystemTools:
    """
    Herramientas de sistema avanzadas para ATOMUM v5.0.

    Expone tres métodos principales gobernados por política:

    * :meth:`list_directory` – lista de forma segura los contenidos de un directorio.
    * :meth:`get_system_info` – devuelve un diagnóstico rápido del entorno.
    * :meth:`execute_safe_command` – ejecuta un comando externo con control de
      tiempo límite duro y validación de patrones peligrosos.
    """

    def __init__(
        self,
        governance: Optional[GovernanceController] = None,
        guardrails: Optional[Guardrails] = None,
        actor_name: str = "SystemTools",
    ) -> None:
        """Inicializa la instancia mostrando un mensaje de arranque."""
        self.governance: Optional[GovernanceController] = governance
        self.guardrails: Guardrails = guardrails or Guardrails(governance=governance)
        self.actor_name: str = actor_name
        print("⚡ [Skills: System] Herramientas de sistema avanzadas inicializadas.")

    @enforce_policy(impact=ActionImpact.READ_ONLY, action_name="list_directory")
    def list_directory(self, path: str | os.PathLike = ".") -> List[str]:
        """
        Lista los archivos y carpetas en un directorio dado.

        Parameters
        ----------
        path: str | os.PathLike, optional
            Ruta del directorio a inspeccionar. Por defecto, el directorio
            actual (``"."``).

        Returns
        -------
        List[str]
            Lista de nombres de entradas dentro del directorio. Si ocurre un
            error, se devuelve una lista vacía.
        """
        try:
            items: List[str] = os.listdir(Path(path))
            print(
                f"📂 [Skills: System] Listando directorio '{path}': "
                f"{len(items)} elementos encontrados."
            )
            return items
        except OSError as exc:
            error_msg = f"❌ [Skills: System Error] No se pudo listar el directorio: {exc}"
            print(error_msg)
            return []

    @enforce_policy(impact=ActionImpact.READ_ONLY, action_name="get_system_info")
    def get_system_info(self) -> Dict[str, Any]:
        """
        Obtiene un diagnóstico rápido del entorno de ejecución.

        Returns
        -------
        dict
            Diccionario con información del sistema operativo, versión de Python,
            arquitectura y directorio de trabajo actual.
        """
        try:
            info: Dict[str, Any] = {
                "platform": platform.system(),
                "release": platform.release(),
                "python_version": platform.python_version(),
                "architecture": platform.machine(),
                "current_working_dir": os.getcwd(),
            }
            print(f"📊 [Skills: System] Diagnóstico de entorno obtenido: {info}")
            return info
        except OSError as exc:
            print(f"❌ [Skills: System Error] No se pudo obtener la info del sistema: {exc}")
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
        command: str | List[str],
        *,
        timeout_sec: float = 10.0,
        cwd: Optional[str | os.PathLike] = None,
    ) -> Dict[str, Any]:
        """
        Ejecuta un comando externo con timeout duro sin usar shell=True.

        Parameters
        ----------
        command: str | List[str]
            Comando a ejecutar como lista de argumentos o cadena parseable con ``shlex``.
        timeout_sec: float, optional
            Tiempo máximo de ejecución en segundos antes de abortar.
        cwd: str | os.PathLike | None, optional
            Directorio de trabajo opcional para el subproceso.

        Returns
        -------
        Dict[str, Any]
            Resultado estructurado con ``ok``, ``returncode``, ``stdout`` y ``stderr``.
        """
        cmd_str = " ".join(command) if isinstance(command, list) else str(command).strip()
        if not cmd_str or not self.guardrails.validate_action(cmd_str):
            raise GuardrailViolation(
                f"Comando bloqueado por política de guardrails: '{cmd_str}'"
            )

        args = shlex.split(cmd_str) if isinstance(command, str) else list(command)
        safe_cwd = str(Path(cwd)) if cwd is not None else None
        effective_timeout = max(0.1, float(timeout_sec))

        try:
            completed = subprocess.run(
                args,
                cwd=safe_cwd,
                capture_output=True,
                text=True,
                timeout=effective_timeout,
                shell=False,
            )
            return {
                "ok": completed.returncode == 0,
                "returncode": completed.returncode,
                "stdout": (completed.stdout or "").strip(),
                "stderr": (completed.stderr or "").strip(),
            }
        except subprocess.TimeoutExpired as exc:
            msg = f"Timeout ({effective_timeout}s) excedido ejecutando '{cmd_str}'"
            print(f"⏱️ [Skills: System Timeout] {msg}")
            return {
                "ok": False,
                "returncode": -1,
                "stdout": (exc.stdout or "") if isinstance(exc.stdout, str) else "",
                "stderr": msg,
                "timed_out": True,
            }
        except OSError as exc:
            msg = f"Error de sistema ejecutando '{cmd_str}': {exc}"
            print(f"❌ [Skills: System Error] {msg}")
            return {
                "ok": False,
                "returncode": -1,
                "stdout": "",
                "stderr": msg,
            }
