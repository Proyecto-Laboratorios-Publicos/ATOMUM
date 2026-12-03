from __future__ import annotations
import json
import os
from typing import Any, Dict, List, Literal, Optional
from atomum.core.config import settings
from pydantic import BaseModel, Field, field_validator
from security.mitre import MitreTechnique
from autonomous_loop.agents.planner import (
    AtomumGraphState,
    PlannerTask,
    route_after_planner
)

class PlannerTask(BaseModel):
    """Representa una subtarea concreta derivada de la directiva principal."""
    id: str = Field(..., description="Identificador único de la tarea, ej. T1")
    title: str = Field(..., description="Título breve de la tarea")
    assigned_agent: Literal[
        "threat_intel",
        "vuln_analyst",
        "security_reviewer",
        "coder",
        "critic",
        "report_agent",
    ] = Field(..., description="Agente especialista al que se delega la tarea")
    rationale: str = Field(..., description="Motivo por el cual se requiere este paso")
    status: Literal["pending", "in_progress", "completed", "skipped"] = Field(default="pending")
    mitre_technique_id: Optional[str] = Field(
        default=None,
        description="ID de la técnica de MITRE ATT&CK asociada, ej. T1596",
    )

    @field_validator("mitre_technique_id")
    @classmethod
    def validate_mitre_technique_id(cls, v: Optional[str]) -> Optional[str]:
        """Valida que el ID de la técnica pertenezca al Enum MitreTechnique."""
        if v is None:
            return v
        valid_ids = [tech.id for tech in MitreTechnique]
        if v not in valid_ids:
            raise ValueError(
                f"El ID '{v}' no es una técnica válida de MITRE ATT&CK. "
                f"Técnicas permitidas: {valid_ids}"
            )
        return v

class CodingChange(BaseModel):
    """Representa un cambio de código específico propuesto por el agente Coder."""
    change_id: str
    file_path: str
    strategy: Literal["patch_proposal", "hardening", "refactor", "test_only"]
    summary: str
    diff_preview: str
    validation_step: str

class CodingAgentReport(BaseModel):
    """Reporte estructurado generado por el agente Coder."""
    target: Optional[str] = None
    changes: List[CodingChange] = Field(default_factory=list)
    ready_for_pr: bool = False
    summary: str

def _extract_prior_context(state: AtomumGraphState) -> Dict[str, Any]:
    """Extrae y consolida información relevante generada por agentes anteriores."""
    prior_context: Dict[str, Any] = {}
    for finding in state.findings:
        agent = finding.get("agent")
        if agent:
            prior_context[agent] = finding.get("report")
    return prior_context

def _fallback_coding_plan(directive: str, target: Optional[str], tasks: List[PlannerTask], prior_context: Dict[str, Any]) -> CodingAgentReport:
    """Genera un reporte de respaldo determinístico si la inferencia LLM falla o está deshabilitada."""
    return CodingAgentReport(
        target=target,
        summary="Plan de codificación generado mediante respaldo determinístico debido a indisponibilidad del LLM o falla en la inferencia.",
        ready_for_pr=False,
    )

def _llm_coding_plan(directive: str, target: Optional[str], tasks: List[PlannerTask], prior_context: Dict[str, Any]) -> Optional[CodingAgentReport]:
    """Usa Gemini para proponer cambios de código estructurados si hay API key."""
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        return None
    try:
        from google import genai
        from google.genai import types

        client = genai.Client(api_key=api_key)
        model = settings.MODEL_NAME
        system_prompt = (
            "Eres el agente Coder de ATOMUM. Recibes directiva, target, tareas y contexto "
            "previo (Threat Intel, Vulnerability Analyst, Security Reviewer, Task Decomposer). "
            "Devuelve ÚNICAMENTE un JSON válido con: "
            "'target' (string o null), "
            "'changes' (lista de objetos con 'change_id', 'file_path', "
            "'strategy' [patch_proposal|hardening|refactor|test_only], 'summary', "
            "'diff_preview', 'validation_step'), "
            "'ready_for_pr' (booleano) y 'summary' (string)."
        )
        payload = json.dumps(
            {
                "directive": directive,
                "target": target,
                "tasks": [t.model_dump() for t in tasks],
                "prior_context": prior_context,
            },
            ensure_ascii=False,
        )

        response = client.models.generate_content(
            model=model,
            contents=f"{system_prompt}\n\nDatos del payload:\n{payload}",
            config=types.GenerateContentConfig(
                temperature=0.2,
                response_mime_type="application/json",
            ),
        )

        raw_content = response.text or "{}"
        parsed = json.loads(raw_content)
        if "target" not in parsed:
            parsed["target"] = target
        return CodingAgentReport.model_validate(parsed)
    except Exception:
        return None

def coding_agent_node(state: AtomumGraphState) -> Dict[str, Any]:
    """Nodo de LangGraph para el agente Coder."""
    directive = state.directive.strip()
    if not directive and not state.target:
        return {
            "errors": [
                *state.errors,
                "Coder recibió estado sin directiva ni objetivo.",
            ],
            "next_agent": None,
        }
    prior_context = _extract_prior_context(state)
    report = _llm_coding_plan(directive, state.target, state.plan, prior_context)
    source = "gemini_llm" if report else "deterministic_fallback"
    if not report:
        report = _fallback_coding_plan(directive, state.target, state.plan, prior_context)
        source = "deterministic_fallback"

    updated_plan: List[PlannerTask] = []
    for task in state.plan:
        if task.assigned_agent == "coder" and task.status == "pending":
            updated_plan.append(task.model_copy(update={"status": "completed"}))
        else:
            updated_plan.append(task)
    temp_state = state.model_copy(update={"plan": updated_plan})
    next_agent = _select_next_agent(temp_state)
    finding_entry = {
        "agent": "coder",
        "source": source,
        "target": report.target,
        "changes_count": len(report.changes),
        "ready_for_pr": report.ready_for_pr,
        "report": report.model_dump(),
    }
    return {
        "plan": updated_plan,
        "next_agent": next_agent,
        "findings": [*state.findings, finding_entry],
        "iteration": state.iteration + 1,
    }

def _select_next_agent(state: AtomumGraphState) -> Optional[str]:
    """Determina la ruta posterior dependiendo del plan ejecutado."""
    return route_after_planner(state)
