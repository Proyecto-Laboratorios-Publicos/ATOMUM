from __future__ import annotations
import json
import os
from typing import Any, Dict, List, Literal, Optional
from atomum.core.config import settings
from langgraph.graph import END, START, StateGraph
from pydantic import BaseModel, Field, field_validator
from security.mitre import MitreTechnique
from autonomous_loop.agents.planner import (
    AtomumGraphState,
    PlannerTask,
    route_after_planner,
)


AgentRole = Literal[
    "threat_intel",
    "vuln_analyst",
    "security_reviewer",
    "coder",
    "critic",
]


class AtomicAction(BaseModel):
    """Paso atómico y ejecutable derivado de una tarea del plan."""
    id: str = Field(..., description="Identificador único, ej. T1.1")
    parent_task_id: str = Field(..., description="ID de la PlannerTask de origen")
    agent: AgentRole = Field(..., description="Agente encargado de ejecutar la acción")
    action_type: Literal[
        "recon", "scan", "code_edit", "review", "verify", "mitigate"
    ] = Field(..., description="Tipo de operación a realizar")
    description: str = Field(..., description="Descripción detallada de la acción")
    mitre_technique_id: Optional[str] = Field(
        default=None,
        description="ID de la técnica de MITRE ATT&CK asociada, ej. T1046",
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


class TaskDecomposerReport(BaseModel):
    """Reporte estructurado generado por el agente Task Decomposer."""
    target: Optional[str] = None
    actions: List[AtomicAction] = Field(default_factory=list)
    summary: str


def _fallback_actions(tasks: List[PlannerTask]) -> List[AtomicAction]:
    """Genera acciones atómicas de respaldo determinístico."""
    fallback_actions: List[AtomicAction] = []
    for task in tasks:
        fallback_actions.append(
            AtomicAction(
                id=f"{task.id}.1",
                parent_task_id=task.id,
                agent="threat_intel" if task.assigned_agent == "threat_intel" else "coder",
                action_type="recon" if task.assigned_agent == "threat_intel" else "code_edit",
                description=f"Ejecución determinística para la tarea: {task.title}",
                mitre_technique_id=task.mitre_technique_id,
            )
        )
    return fallback_actions


def _llm_decomposed_actions(directive: str, tasks: List[PlannerTask], target: Optional[str], prior_context: Dict[str, Any]) -> Optional[TaskDecomposerReport]:
    """Usa Gemini para descomponer tareas en acciones atómicas si hay API key."""
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        return None
    try:
        from google import genai
        from google.genai import types

        client = genai.Client(api_key=api_key)
        model = settings.MODEL_NAME
        system_prompt = (
            "Eres el agente Task Decomposer de ATOMUM. Recibes la directiva, el objetivo, las tareas del plan "
            "y el contexto previo de otros agentes. Tu rol es descomponer cada PlannerTask en pasos ejecutables llamados AtomicActions. "
            "Devuelve ÚNICAMENTE un JSON válido con: 'target' (string o null), "
            "'actions' (lista de objetos AtomicAction con 'id', 'parent_task_id', 'agent' ['threat_intel'|'vuln_analyst'|'security_reviewer'|'coder'|'critic'], 'action_type' ['recon'|'scan'|'code_edit'|'review'|'verify'|'mitigate'], 'description', 'mitre_technique_id') "
            "y 'summary' (string)."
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
        return TaskDecomposerReport.model_validate(parsed)
    except Exception:
        return None


def _extract_prior_context(state: AtomumGraphState) -> Dict[str, Any]:
    """Extrae y consolida información relevante generada por agentes anteriores."""
    prior_context: Dict[str, Any] = {}
    for finding in state.findings:
        agent = finding.get("agent")
        if agent:
            prior_context[agent] = finding.get("report")
    return prior_context


def task_decompose_node(state: AtomumGraphState) -> Dict[str, Any]:
    """Nodo principal de descomposición de tareas dentro del flujo de ATOMUM."""
    directive = state.directive.strip()
    target = state.target
    tasks = state.plan
    if not tasks:
        return {
            "errors": [*state.errors, "Task Decomposer no recibió un plan para descomponer."],
            "next_agent": None,
        }
        
    prior_context = _extract_prior_context(state)
    report = _llm_decomposed_actions(directive, tasks, target, prior_context)
    source = "gemini_llm" if report else "deterministic_fallback"
    
    if not report:
        actions = _fallback_actions(tasks)
        summary = "Acciones generadas mediante respaldo determinístico."
        report = TaskDecomposerReport(target=target, actions=actions, summary=summary)
        
    finding_entry = {
        "agent": "task_decomposer",
        "source": source,
        "target": report.target,
        "actions_count": len(report.actions),
        "report": report.model_dump(),
    }
    
    return {
        "findings": [*state.findings, finding_entry],
        "next_agent": route_after_planner(state),
        "iteration": state.iteration + 1,
    }
