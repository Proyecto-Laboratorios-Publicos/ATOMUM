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
    route_after_planner,
)

CriticVerdict = Literal["accept", "revise", "escalate_or_reject"]

class CritiquePoint(BaseModel):
    """Observación crítica puntual sobre el resultado o propuesta actual."""
    point_id: str = Field(..., description="Identificador del punto, ej. CRIT-1")
    dimension: Literal[
        "alignment",
        "completeness",
        "safety_and_guardrails",
        "maintainability",
    ] = Field(default="alignment", description="Dimensión evaluada")
    severity: Literal["minor", "major", "blocker"] = Field(
        default="minor", description="Impacto de la observación"
    )
    observation: str = Field(..., description="Descripción objetiva de lo observado")
    action_required: str = Field(
        ..., description="Ajuste concreto o criterio para cerrar el ciclo"
    )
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

class CriticReport(BaseModel):
    """Reporte estructurado generado por el agente Critic."""
    target: Optional[str] = None
    verdict: CriticVerdict
    critiques: List[CritiquePoint] = Field(default_factory=list)
    summary: str

def _fallback_critical_evaluation(directive: str, target: Optional[str], plan: List[PlannerTask], context: Dict[str, Any]) -> CriticReport:
    """Genera una evaluación de respaldo determinística si la inferencia LLM falla o está deshabilitada."""
    return CriticReport(
        target=target,
        verdict="evaluate",
        summary="Evaluación crítica generada mediante respaldo determinístico debido a indisponibilidad del LLM o falla en la inferencia.",
    )

def _llm_critique(directive: str, target: Optional[str], plan: List[PlannerTask], context: Dict[str, Any]) -> Optional[CriticReport]:
    """Usa Gemini para generar la evaluación crítica si hay API key configurada."""
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        return None
    try:
        from google import genai
        from google.genai import types

        client = genai.Client(api_key=api_key)
        model = settings.MODEL_NAME
        system_prompt = (
            "Eres el agente Critic de ATOMUM. Evalúas críticamente los resultados o propuestas de los agentes técnicos "
            "(Threat Intel, Vulnerability Analyst, Security Reviewer, Task Decomposer, Coder). "
            "Devuelve ÚNICAMENTE un JSON válido con: 'target', 'verdict' ['accept', 'revise', 'escalate_or_reject'], "
            "'critiques' (lista de objetos CritiquePoint) y 'summary'."
        )
        payload = json.dumps(
            {
                "directive": directive,
                "target": target,
                "plan": [t.model_dump() for t in plan],
                "context": context,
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
        return CriticReport.model_validate(parsed)
    except Exception:
        return None

def critic_agent_node(state: AtomumGraphState) -> Dict[str, Any]:
    """Nodo de LangGraph para el agente Critic."""
    directive = state.directive.strip()
    target = state.target
    plan = state.plan
    
    # Extraer variables de contexto previas combinando los findings del estado
    prior_context: Dict[str, Any] = {}
    for finding in state.findings:
        agent = finding.get("agent")
        if agent:
            prior_context[agent] = finding.get("report")
            
    report = _llm_critique(directive, target, plan, prior_context)
    source = "gemini_llm" if report else "deterministic_fallback"
    
    if not report:
        report = _fallback_critical_evaluation(directive, target, plan, prior_context)
    
    finding_entry = {
        "agent": "critic",
        "source": source,
        "target": report.target,
        "verdict": report.verdict,
        "critique_count": len(report.critiques),
        "report": report.model_dump(),
    }
    
    return {
        "findings": [*state.findings, finding_entry],
        "verdict": report.verdict,
        "iteration": state.iteration + 1,
    }
