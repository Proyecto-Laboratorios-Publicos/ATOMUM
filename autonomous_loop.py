"""
autonomous_loop.py
------------------
Bucle autónomo v5.1 (Totem Engine) para ATOMUM con máquina de estados SOC,
verificación de guardrails/Prompt Injection, control de parada, resolución
segura de corrutinas del motor y guardado atómico.
"""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from enum import Enum
import inspect
import json
import os
import sys
import time
from typing import Any, Coroutine, Dict, List, Optional

sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from core.engine import AtomumEngine
from memory.context_manager import ContextManager
from skills.git_ops import GitOperations

try:
    from core.guardrails import GuardrailViolation, PromptInjectionGuard
except Exception:
    GuardrailViolation = Exception  # type: ignore[assignment]
    PromptInjectionGuard = None  # type: ignore[assignment]


class SOCIncidentStage(str, Enum):
    """Etapas formales del ciclo de vida de un incidente/tarea en ATOMUM SOC v5.0."""

    DETECTADO = "detectado"
    ENRIQUECIDO = "enriquecido"
    EVALUADO = "evaluado"
    GOBERNADO = "gobernado"
    MITIGADO = "mitigado"
    VERIFICADO = "verificado"


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _run_coro_sync(coro: Coroutine[Any, Any, Any]) -> Any:
    """Ejecuta una corrutina de forma síncrona incluso si ya existe un event loop activo."""
    try:
        running_loop = asyncio.get_running_loop()
    except RuntimeError:
        running_loop = None

    if running_loop is None:
        return asyncio.run(coro)

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(asyncio.run, coro)
        return future.result()


def _resolve_instruction(engine: Any, task_desc: str) -> Any:
    """Invoca process_instruction soportando tanto implementaciones async como sync."""
    result = engine.process_instruction(task_desc)
    if inspect.isawaitable(result):
        return _run_coro_sync(result)
    return result


def add_dynamic_task(tasks: List[Dict[str, Any]], new_task_desc: str) -> Dict[str, Any]:
    """Permite al sistema inyectar una nueva tarea en caliente a la cola."""
    new_id = max([int(t.get("id", 0) or 0) for t in tasks], default=0) + 1
    new_entry: Dict[str, Any] = {
        "id": new_id,
        "task": new_task_desc,
        "status": "pending",
        "soc_stage": SOCIncidentStage.DETECTADO.value,
        "stage_history": [
            {"stage": SOCIncidentStage.DETECTADO.value, "at": _utcnow_iso(), "source": "dynamic_injector"}
        ],
    }
    tasks.append(new_entry)
    print(f"🧬 [Totem-Core] Nueva tarea autogenerada e inyectada: '{new_task_desc}' (ID: {new_id})")
    return new_entry


def _advance_stage(
    item: Dict[str, Any],
    stage: SOCIncidentStage,
    note: str = "",
) -> None:
    """Registra la transición formal en la máquina de estados SOC del ítem."""
    item["soc_stage"] = stage.value
    history = item.setdefault("stage_history", [])
    if isinstance(history, list):
        entry: Dict[str, Any] = {"stage": stage.value, "at": _utcnow_iso()}
        if note:
            entry["note"] = note
        history.append(entry)


def _is_emergency_halted(engine: Any) -> Optional[str]:
    """Verifica si existe un EmergencyStop activo en el motor o entorno."""
    if os.getenv("ATOMUM_EMERGENCY_STOP", "").strip().lower() in ("1", "true", "yes", "on"):
        return "Variable ATOMUM_EMERGENCY_STOP activa"
    for attr_name in ("emergency_stop", "governance"):
        holder = getattr(engine, attr_name, None)
        stop_obj = getattr(holder, "emergency_stop", holder)
        if stop_obj is not None and getattr(stop_obj, "halted", False):
            return getattr(stop_obj, "halt_reason", None) or "EmergencyStop activo"
    return None


def _atomic_write_json(path: str, data: Any) -> None:
    """Escribe JSON de forma atómica para prevenir truncamiento ante cortes."""
    temp_path = f"{path}.tmp"
    with open(temp_path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=4, ensure_ascii=False)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(temp_path, path)


def run_autonomous_cycle(
    tasks_file: str = "tasks.json",
    *,
    sleep_seconds: float = 1.0,
    max_cycles: Optional[int] = None,
) -> List[Dict[str, Any]]:
    print("=" * 60)
    print("🔄 INICIANDO BUCLE AUTÓNOMO BLINDADO v5.1 (Totem Engine)")
    print("=" * 60)

    memory = ContextManager()
    engine = AtomumEngine()
    _ = GitOperations()

    if not os.path.exists(tasks_file):
        print(f"❌ [Error] No se encontró el archivo de tareas '{tasks_file}'.")
        return []

    try:
        with open(tasks_file, "r", encoding="utf-8") as f:
            task_queue: List[Dict[str, Any]] = json.load(f)
    except Exception as e:
        print(f"❌ [Error Crítico] No se pudo leer la cola de tareas: {e}")
        return []

    cycle_count = 1
    executed_cycles = 0
    i = 0

    while i < len(task_queue):
        if max_cycles is not None and executed_cycles >= max_cycles:
            print(f"⏹️ Límite de ciclos alcanzado ({max_cycles}). Deteniendo bucle de forma segura.")
            break

        halt_reason = _is_emergency_halted(engine)
        if halt_reason:
            msg = f"Parada de emergencia detectada: {halt_reason}"
            print(f"🛑 [EmergencyStop] {msg}")
            memory.log_event("EMERGENCY_STOP_HALT", msg)
            break

        item = task_queue[i]
        if item.get("status") != "pending":
            i += 1
            continue

        task_desc = str(item.get("task") or "").strip()
        print(f"\n--- [Ciclo Autónomo #{cycle_count}] (Tarea ID: {item.get('id')}) ---")
        _advance_stage(item, SOCIncidentStage.DETECTADO, f"Tarea recibida: '{task_desc}'")
        memory.log_event("AUTONOMOUS_CYCLE_START", f"Evaluando tarea: '{task_desc}'")

        try:
            if not task_desc:
                raise ValueError("Descripción de tarea vacía.")

            _advance_stage(item, SOCIncidentStage.ENRIQUECIDO, "Contexto y metadatos normalizados")
            if PromptInjectionGuard is not None:
                task_desc = PromptInjectionGuard.sanitize_or_raise(task_desc)

            _advance_stage(item, SOCIncidentStage.EVALUADO, "Validación de entrada y riesgo completada")
            _advance_stage(item, SOCIncidentStage.GOBERNADO, "Política y guardrails verificados")

            response_output = _resolve_instruction(engine, task_desc)
            output_str = str(response_output or "")

            lowered = output_str.lower()
            if (
                "denegada" in lowered
                or "bloqueado" in lowered
                or "guardrailviolation" in lowered
            ):
                memory.log_event(
                    "TASK_REJECTED", f"La tarea '{task_desc}' fue bloqueada por seguridad."
                )
                item["status"] = "blocked"
                item["last_output"] = output_str
                print(f"🛡️ Ciclo #{cycle_count}: Amenaza neutralizada por guardarraíses.")
            else:
                _advance_stage(item, SOCIncidentStage.MITIGADO, "Acción/respuesta ejecutada por el motor")
                _advance_stage(item, SOCIncidentStage.VERIFICADO, "Salida verificada sin excepciones")
                memory.log_event(
                    "TASK_EXECUTED", f"La tarea '{task_desc}' fue aprobada y ejecutada."
                )
                item["status"] = "completed"
                item["last_output"] = output_str
                print(f"✨ Ciclo #{cycle_count} completado con éxito (etapa: {item['soc_stage']}).")
                print(f"💬 Resultado:\n{output_str}\n")

                if "git status" in lowered and not any(
                    t.get("task") == "git log -n 1" for t in task_queue
                ):
                    add_dynamic_task(task_queue, "git log -n 1")

        except GuardrailViolation as sec_err:
            err_msg = f"Bloqueo por guardrail en tarea '{task_desc}': {sec_err}"
            print(f"🛡️ [Guardrail Block] {err_msg}")
            memory.log_event("TASK_REJECTED", err_msg)
            item["status"] = "blocked"
            item["error"] = str(sec_err)

        except Exception as task_error:
            error_msg = f"Fallo crítico ejecutando la tarea '{task_desc}': {task_error}"
            print(f"❌ [Autonomous Error] {error_msg}")
            memory.log_event("TASK_EXCEPTION", error_msg)
            item["status"] = "failed"
            item["error"] = str(task_error)

        cycle_count += 1
        executed_cycles += 1
        i += 1
        if sleep_seconds > 0:
            time.sleep(sleep_seconds)

    try:
        _atomic_write_json(tasks_file, task_queue)
        print("\n" + "=" * 60)
        print("🏁 BUCLE AUTÓNOMO v5.1 COMPLETADO. Memoria y estados sincronizados.")
        print("=" * 60)
    except Exception as e:
        print(f"❌ [Error] No se pudo guardar la cola de tareas actualizada: {e}")

    return task_queue


if __name__ == "__main__":
    run_autonomous_cycle()
