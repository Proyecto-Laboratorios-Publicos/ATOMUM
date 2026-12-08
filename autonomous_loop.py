"""
autonomous_loop.py
------------------
Bucle autónomo v5.3 (Totem SOC Engine) para ATOMUM:
- Orquesta roles especialistas (Recon, ThreatIntel/CBOM, Mitigation y Cognitive Engine).
- Integra GovernanceController (ScopeGuard, EmergencyStop, cadena SHA-256) y ValidatedEvidence.
- Prioriza tareas pendientes, ejecuta máquina de estados SOC, sanitiza Prompt Injection
  y guarda la cola de forma atómica.
"""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from enum import Enum
import hashlib
import inspect
import json
import os
import re
import sys
import time
from typing import Any, Coroutine, Dict, List, Optional

sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from core.engine import AtomumEngine
from core.governance import (
    ActionImpact,
    GovernanceController,
    ScopePolicy,
    ValidatedEvidence,
)
from memory.context_manager import ContextManager
from skills.git_ops import GitOperations

try:
    from core.guardrails import GuardrailViolation, PromptInjectionGuard
except Exception:
    GuardrailViolation = Exception  # type: ignore[assignment]
    PromptInjectionGuard = None  # type: ignore[assignment]

try:
    from security.cve_cbom import CBOMAnalyzer, OfflineCPERepository
except Exception:
    CBOMAnalyzer = None  # type: ignore[assignment]
    OfflineCPERepository = None  # type: ignore[assignment]

try:
    from security.port_scanner.detector import HardenedPortDetector
except Exception:
    HardenedPortDetector = None  # type: ignore[assignment]

try:
    from utils.exporter import AuditReportExporter
except Exception:
    AuditReportExporter = None  # type: ignore[assignment]


class SOCIncidentStage(str, Enum):
    """Etapas formales del ciclo de vida de un incidente/tarea en ATOMUM SOC v5.3."""

    DETECTADO = "detectado"
    ENRIQUECIDO = "enriquecido"
    EVALUADO = "evaluado"
    GOBERNADO = "gobernado"
    MITIGADO = "mitigado"
    VERIFICADO = "verificado"


class AgentRole(str, Enum):
    """Roles operativos de los agentes especialistas en el bucle SOC."""

    RECON = "recon"
    THREAT_INTEL = "threat_intel"
    MITIGATION = "mitigation"
    COGNITIVE = "cognitive"


_DANGEROUS_PATTERNS = re.compile(
    r"(?:\brm\s+-rf\b|\bmkfs\b|\bdd\s+if=|\bshutdown\b|\breboot\b|:\(\)\s*\{\s*:\|\:&\s*\};:)",
    re.IGNORECASE,
)

_PRIORITY_RANK: Dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
}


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


def _infer_agent_role(item: Dict[str, Any], task_desc: str) -> AgentRole:
    """Determina qué agente especialista debe atender la tarea."""
    explicit_role = str(item.get("agent_role") or item.get("role") or "").strip().lower()
    for role in AgentRole:
        if explicit_role == role.value:
            return role

    lowered = task_desc.lower()
    if any(kw in lowered for kw in ("cbom", "cve", "cpe", "sbom", "vulnerabilidad", "dependenc")):
        return AgentRole.THREAT_INTEL
    if any(kw in lowered for kw in ("puerto", "port", "scan", "escaneo", "recon", "osint", "superficie")):
        return AgentRole.RECON
    if any(kw in lowered for kw in ("mitig", "remedi", "hardening", "parche", "contencion")):
        return AgentRole.MITIGATION
    return AgentRole.COGNITIVE


def _select_next_pending_index(task_queue: List[Dict[str, Any]]) -> Optional[int]:
    """Selecciona el índice de la próxima tarea pendiente priorizando severidad y luego ID."""
    best_idx: Optional[int] = None
    best_key: Optional[tuple[int, int, int]] = None

    for idx, item in enumerate(task_queue):
        if item.get("status") != "pending":
            continue
        prio_label = str(item.get("priority") or "medium").strip().lower()
        prio_rank = _PRIORITY_RANK.get(prio_label, 2)
        try:
            item_id = int(item.get("id", idx + 1) or (idx + 1))
        except (TypeError, ValueError):
            item_id = idx + 1
        key = (prio_rank, item_id, idx)
        if best_key is None or key < best_key:
            best_key = key
            best_idx = idx

    return best_idx


def add_dynamic_task(
    tasks: List[Dict[str, Any]],
    new_task_desc: str,
    *,
    agent_role: str = AgentRole.COGNITIVE.value,
    priority: str = "medium",
) -> Dict[str, Any]:
    """Permite al sistema inyectar una nueva tarea en caliente a la cola."""
    new_id = max([int(t.get("id", 0) or 0) for t in tasks], default=0) + 1
    new_entry: Dict[str, Any] = {
        "id": new_id,
        "task": new_task_desc,
        "agent_role": agent_role,
        "priority": priority,
        "status": "pending",
        "soc_stage": SOCIncidentStage.DETECTADO.value,
        "stage_history": [
            {
                "stage": SOCIncidentStage.DETECTADO.value,
                "at": _utcnow_iso(),
                "source": "dynamic_injector",
            }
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


def _is_emergency_halted(engine: Any, governance: GovernanceController) -> Optional[str]:
    """Verifica si existe un EmergencyStop activo en gobernanza, motor o entorno."""
    if os.getenv("ATOMUM_EMERGENCY_STOP", "").strip().lower() in ("1", "true", "yes", "on"):
        return "Variable ATOMUM_EMERGENCY_STOP activa"
    if governance.emergency_stop.is_triggered:
        return governance.emergency_stop.halt_reason or "EmergencyStop activo en GovernanceController"
    for attr_name in ("emergency_stop", "governance"):
        holder = getattr(engine, attr_name, None)
        stop_obj = getattr(holder, "emergency_stop", holder)
        if stop_obj is not None and getattr(stop_obj, "halted", False):
            return getattr(stop_obj, "halt_reason", None) or "EmergencyStop activo"
    return None


def _atomic_write_json(path: str, data: Any) -> None:
    """Escribe JSON de forma atómica para prevenir truncamiento ante cortes."""
    parent_dir = os.path.dirname(os.path.abspath(path))
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)
    temp_path = f"{path}.tmp"
    with open(temp_path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=4, ensure_ascii=False)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(temp_path, path)


def _build_default_governance() -> GovernanceController:
    """Construye un GovernanceController alineado con el alcance del repositorio y localhost."""
    raw_domains = os.getenv(
        "ATOMUM_ALLOWED_DOMAINS",
        "localhost,127.0.0.1,github.com,Proyecto-Laboratorios-Publicos/ATOMUM",
    )
    allowed_domains = [d.strip() for d in raw_domains.split(",") if d.strip()]
    policy = ScopePolicy(
        allowed_domains=allowed_domains,
        allowed_cidrs=["127.0.0.0/8", "::1/128"],
    )
    return GovernanceController(policy)


def _run_cbom_dependency_audit(req_path: str) -> Dict[str, Any]:
    """Analiza dependencias desde un archivo requirements y correlaciona contra OfflineCPERepository."""
    repo = None
    if OfflineCPERepository is not None:
        for candidate_db in ("cpe_database.json", os.path.join("data", "cpe_database.json")):
            if os.path.isfile(candidate_db) and hasattr(OfflineCPERepository, "from_json_file"):
                try:
                    repo = OfflineCPERepository.from_json_file(candidate_db)
                    break
                except Exception:
                    repo = None
        if repo is None:
            repo = OfflineCPERepository()

    packages: List[str] = []
    with open(req_path, "r", encoding="utf-8", errors="replace") as fh:
        for raw_line in fh:
            line = raw_line.split("#", 1)[0].strip()
            if not line or line.startswith(("-", "git+", "http://", "https://")):
                continue
            pkg_name = re.split(r"[<>=!~;\[\s]", line, maxsplit=1)[0].strip()
            if pkg_name:
                packages.append(pkg_name)

    matches_by_pkg: Dict[str, Any] = {}
    all_cves: List[str] = []
    if repo is not None:
        for pkg in packages[:120]:
            found = repo.correlate_banner(pkg)
            if found:
                serialized = [m.model_dump() if hasattr(m, "model_dump") else str(m) for m in found]
                matches_by_pkg[pkg] = serialized
                for m in found:
                    for cve in getattr(m, "cves", []) or []:
                        if cve not in all_cves:
                            all_cves.append(cve)

    _ = CBOMAnalyzer() if CBOMAnalyzer is not None else None
    return {
        "requirements_file": req_path,
        "packages_inspected": len(packages),
        "matched_packages_count": len(matches_by_pkg),
        "correlated_cves": all_cves,
        "matches": matches_by_pkg,
    }


def _dispatch_specialist_agent(
    role: AgentRole,
    item: Dict[str, Any],
    task_desc: str,
    engine: AtomumEngine,
    governance: GovernanceController,
) -> tuple[str, str]:
    """Ejecuta la tarea mediante el agente especialista correspondiente y devuelve (source_tool, output)."""
    target = str(item.get("target") or "localhost").strip()

    if role == AgentRole.THREAT_INTEL:
        req_path = str(item.get("requirements_file") or "requirements.txt")
        if os.path.isfile(req_path) and (OfflineCPERepository is not None or CBOMAnalyzer is not None):
            try:
                report = _run_cbom_dependency_audit(req_path)
                return "security.cve_cbom", json.dumps(report, ensure_ascii=False, default=str)
            except Exception as exc:
                print(f"⚠️ [ThreatIntelAgent] Fallback a motor cognitivo tras aviso en CBOM: {exc}")

    if role == AgentRole.RECON and HardenedPortDetector is not None:
        decision = governance.authorize_action(
            actor="recon_agent",
            action_name="passive_port_probe",
            impact=ActionImpact.PASSIVE_RECON,
            host=target,
        )
        if not decision.allowed:
            raise GuardrailViolation(
                f"Recon bloqueado por gobernanza ({decision.code}): {decision.reason}"
            )

        try:
            raw_ports = item.get("ports") or [80, 443, 8501]
            ports = [int(p) for p in raw_ports if isinstance(p, (int, str)) and str(p).strip().isdigit()]
            detector = HardenedPortDetector(governance=governance)
            if hasattr(detector, "scan_ports_sync"):
                scan_res = detector.scan_ports_sync(host=target, ports=ports)
            elif hasattr(detector, "scan_ports"):
                scan_res = _run_coro_sync(detector.scan_ports(host=target, ports=ports))
            else:
                scan_res = None

            if scan_res is not None:
                payload = scan_res.to_dict() if hasattr(scan_res, "to_dict") else scan_res
                return "security.port_scanner", json.dumps(payload, ensure_ascii=False, default=str)
        except Exception as exc:
            print(f"⚠️ [ReconAgent] Fallback a motor cognitivo tras aviso en escáner: {exc}")

    decision = governance.authorize_action(
        actor=f"{role.value}_agent",
        action_name="execute_soc_directive",
        impact=ActionImpact.LOW_IMPACT,
        host="localhost",
    )
    if not decision.allowed:
        raise GuardrailViolation(f"Directiva bloqueada ({decision.code}): {decision.reason}")

    enriched_prompt = f"[ROL SOC: {role.value.upper()}] {task_desc}"
    output = _resolve_instruction(engine, enriched_prompt)
    return f"atomum.engine.{role.value}", str(output or "")


def _export_cycle_audit(
    governance: GovernanceController,
    task_queue: List[Dict[str, Any]],
) -> None:
    """Exporta un snapshot forense de auditoría si AuditReportExporter está disponible."""
    try:
        os.makedirs("memory", exist_ok=True)
        chain_ok, chain_msg = governance.verify_audit_chain()
        payload = {
            "generated_at": _utcnow_iso(),
            "audit_chain_valid": chain_ok,
            "audit_chain_status": chain_msg,
            "audit_records_count": len(governance.audit_log),
            "audit_log": json.loads(governance.export_audit_log_json()),
            "tasks_summary": {
                "total": len(task_queue),
                "completed": sum(1 for t in task_queue if t.get("status") == "completed"),
                "blocked": sum(1 for t in task_queue if t.get("status") == "blocked"),
                "failed": sum(1 for t in task_queue if t.get("status") == "failed"),
                "pending": sum(1 for t in task_queue if t.get("status") == "pending"),
            },
        }
        _atomic_write_json("memory/last_soc_audit.json", payload)
        if AuditReportExporter is not None and hasattr(AuditReportExporter, "export_json"):
            AuditReportExporter.export_json(payload, "memory/last_soc_audit_report.json")
    except Exception as exc:
        print(f"⚠️ [AuditExporter] No se pudo escribir el reporte forense: {exc}")


def run_autonomous_cycle(
    tasks_file: str = "tasks.json",
    *,
    sleep_seconds: float = 1.0,
    max_cycles: Optional[int] = None,
    governance: Optional[GovernanceController] = None,
) -> List[Dict[str, Any]]:
    print("=" * 60)
    print("🔄 INICIANDO BUCLE AUTÓNOMO BLINDADO v5.3 (Totem SOC Engine)")
    print("=" * 60)

    memory = ContextManager()
    engine = AtomumEngine()
    gov = governance or _build_default_governance()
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

    while True:
        if max_cycles is not None and executed_cycles >= max_cycles:
            print(f"⏹️ Límite de ciclos alcanzado ({max_cycles}). Deteniendo bucle de forma segura.")
            break

        halt_reason = _is_emergency_halted(engine, gov)
        if halt_reason:
            msg = f"Parada de emergencia detectada: {halt_reason}"
            print(f"🛑 [EmergencyStop] {msg}")
            memory.log_event("EMERGENCY_STOP_HALT", msg)
            break

        next_idx = _select_next_pending_index(task_queue)
        if next_idx is None:
            break

        item = task_queue[next_idx]
        task_desc = str(item.get("task") or "").strip()
        role = _infer_agent_role(item, task_desc)
        item["agent_role"] = role.value

        print(
            f"\n--- [Ciclo Autónomo #{cycle_count}] (Tarea ID: {item.get('id')} | Agente: {role.value}) ---"
        )
        _advance_stage(
            item,
            SOCIncidentStage.DETECTADO,
            f"Tarea recibida para {role.value}: '{task_desc}'",
        )
        memory.log_event(
            "AUTONOMOUS_CYCLE_START", f"[{role.value}] Evaluando tarea: '{task_desc}'"
        )

        try:
            if not task_desc:
                raise ValueError("Descripción de tarea vacía.")

            if _DANGEROUS_PATTERNS.search(task_desc):
                raise GuardrailViolation(
                    f"Comando destructivo bloqueado por seguridad: '{task_desc}'"
                )

            _advance_stage(item, SOCIncidentStage.ENRIQUECIDO, f"Asignado a agente '{role.value}'")
            if PromptInjectionGuard is not None:
                task_desc = PromptInjectionGuard.sanitize_or_raise(task_desc)

            _advance_stage(
                item, SOCIncidentStage.EVALUADO, "Validación de entrada y riesgo completada"
            )
            _advance_stage(item, SOCIncidentStage.GOBERNADO, "Política y guardrails verificados")

            source_tool, output_str = _dispatch_specialist_agent(
                role=role,
                item=item,
                task_desc=task_desc,
                engine=engine,
                governance=gov,
            )

            lowered = output_str.lower()
            if (
                "denegada" in lowered
                or "bloqueado" in lowered
                or "guardrailviolation" in lowered
            ):
                gov.record_execution_result(
                    actor=f"{role.value}_agent",
                    action_type=ActionImpact.LOW_IMPACT,
                    target=str(item.get("target") or "localhost"),
                    success=False,
                    error_detail="Bloqueado por guardrails del motor",
                )
                memory.log_event(
                    "TASK_REJECTED", f"La tarea '{task_desc}' fue bloqueada por seguridad."
                )
                item["status"] = "blocked"
                item["last_output"] = output_str
                print(f"🛡️ Ciclo #{cycle_count}: Amenaza neutralizada por guardarraíses.")
            else:
                output_sha256 = hashlib.sha256(output_str.encode("utf-8")).hexdigest()
                evidence = ValidatedEvidence(
                    source_tool=source_tool,
                    target=str(item.get("target") or "localhost"),
                    command_or_query=task_desc,
                    observed_data={
                        "agent_role": role.value,
                        "mission_type": item.get("mission_type", "general"),
                        "task_id": item.get("id"),
                        "output_sha256": output_sha256,
                    },
                    raw_excerpt=output_str[:1000],
                )
                gov.record_execution_result(
                    actor=f"{role.value}_agent",
                    action_type=ActionImpact.LOW_IMPACT,
                    target=evidence.target,
                    success=True,
                )
                _advance_stage(item, SOCIncidentStage.MITIGADO, f"Ejecutado vía {source_tool}")
                _advance_stage(
                    item,
                    SOCIncidentStage.VERIFICADO,
                    f"Evidencia sellada SHA-256: {evidence.evidence_sha256[:16]}...",
                )
                memory.log_event(
                    "TASK_EXECUTED",
                    f"[{role.value}] Tarea ejecutada (SHA-256: {evidence.evidence_sha256[:12]}): '{task_desc}'",
                )
                item["status"] = "completed"
                item["evidence_sha256"] = evidence.evidence_sha256
                item["output_sha256"] = output_sha256
                item["source_tool"] = source_tool
                item["last_output"] = output_str
                print(
                    f"✨ Ciclo #{cycle_count} completado con éxito (etapa: {item['soc_stage']} | SHA-256: {evidence.evidence_sha256[:12]})."
                )
                print(f"💬 Resultado:\n{output_str}\n")

                if "git status" in lowered and not any(
                    t.get("task") == "git log -n 1" for t in task_queue
                ):
                    add_dynamic_task(
                        task_queue, "git log -n 1", agent_role=AgentRole.COGNITIVE.value
                    )

        except GuardrailViolation as sec_err:
            err_msg = f"Bloqueo por guardrail en tarea '{task_desc}': {sec_err}"
            print(f"🛡️ [Guardrail Block] {err_msg}")
            gov.record_execution_result(
                actor=f"{role.value}_agent",
                action_type=ActionImpact.LOW_IMPACT,
                target=str(item.get("target") or "localhost"),
                success=False,
                error_detail=str(sec_err),
            )
            memory.log_event("TASK_REJECTED", err_msg)
            item["status"] = "blocked"
            item["error"] = str(sec_err)

        except Exception as task_error:
            error_msg = f"Fallo crítico ejecutando la tarea '{task_desc}': {task_error}"
            print(f"❌ [Autonomous Error] {error_msg}")
            gov.record_execution_result(
                actor=f"{role.value}_agent",
                action_type=ActionImpact.LOW_IMPACT,
                target=str(item.get("target") or "localhost"),
                success=False,
                error_detail=str(task_error),
            )
            memory.log_event("TASK_EXCEPTION", error_msg)
            item["status"] = "failed"
            item["error"] = str(task_error)

        cycle_count += 1
        executed_cycles += 1
        if sleep_seconds > 0:
            time.sleep(sleep_seconds)

    _export_cycle_audit(gov, task_queue)

    try:
        _atomic_write_json(tasks_file, task_queue)
        chain_ok, chain_msg = gov.verify_audit_chain()
        print("\n" + "=" * 60)
        print(f"🏁 BUCLE AUTÓNOMO v5.3 COMPLETADO. Cadena SHA-256: {chain_msg}")
        print("=" * 60)
    except Exception as e:
        print(f"❌ [Error] No se pudo guardar la cola de tareas actualizada: {e}")

    return task_queue


if __name__ == "__main__":
    run_autonomous_cycle()
