from __future__ import annotations
import json
import os
from typing import Any, Dict, List, Literal, Optional
from atomum.core.config import settings
from pydantic import BaseModel, Field
from security.mitre import MitreTechnique
from autonomous_loop.agents.planner import (
    AtomumGraphState,
    PlannerTask,
    route_after_planner,
)

class FinalReport(BaseModel):
    """Informe final consolidado del ciclo de ejecución de ATOMUM."""
    title: str = Field(..., description="Título ejecutivo del informe")
    directive: str = Field(..., description="Directiva original del ciclo")
    target: Optional[str] = Field(default=None, description="Objetivo evaluado")
    status: Literal["completed", "completed_with_warnings", "blocked_or_escalated"] = Field(
        default="completed", description="Estado final de cierre del flujo"
    )
    executive_summary: str = Field(default="", description="Resumen claro y directo de lo realizado y hallado")
    key_findings: List[str] = Field(default_factory=list, description="Puntos clave consolidados de los agentes previos")
    proposed_actions: List[str] = Field(default_factory=list, description="Acciones de mitigación o mejora recomendadas")
    mitre_techniques_observed: List[str] = Field(default_factory=list, description="IDs de técnicas MITRE observadas")

def _extract_reports_context(state: AtomumGraphState) -> Dict[str, Any]:
    """Consolida los reportes generados por los agentes durante el ciclo."""
    reports_context: Dict[str, Any] = {}
    for finding in state.findings:
        agent = finding.get("agent")
        if agent:
            reports_context[agent] = finding.get("report")
    return reports_context

def _fallback_final_report(directive: str, target: Optional[str], reports: Dict[str, Any]) -> FinalReport:
    """Genera un reporte final de respaldo si la inferencia LLM falla o está deshabilitada."""
    return FinalReport(
        title="Informe de Ejecución - Cierre Determinístico",
        directive=directive,
        target=target,
        status="completed_with_warnings",
        executive_summary="El ciclo se completó, pero no se pudo generar el resumen ejecutivo mediante LLM (API key no configurada o error de inferencia).",
        key_findings=[f"Se procesaron {len(reports)} módulos de agentes durante este despliegue."],
        proposed_actions=["Revisar logs detallados para verificar el éxito de las operaciones técnicas."],
    )

def _llm_final_report(directive: str, target: Optional[str], reports: Dict[str, Any]) -> Optional[FinalReport]:
    """Usa Gemini para redactar el informe final consolidado si hay API key configurada."""
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        return None
    try:
        from google import genai
        from google.genai import types

        client = genai.Client(api_key=api_key)
        model = settings.MODEL_NAME
        system_prompt = (
            "Eres el agente Report del sistema ATOMUM. Recibes la directiva original, el objetivo técnico "
            "y un reporte estructurado que consolida los hallazgos de los agentes técnicos previos de la arquitectura, "
            "tales como Threat Intel, Vulnerability Analyst, Security Reviewer, Task Decomposer y Coder. "
            "Tu tarea es redactar y unificar el informe final de cierre del ciclo. "
            "Devuelve ÚNICAMENTE un JSON válido con: 'title', 'directive', 'target', "
            "'status' ['completed'|'completed_with_warnings'|'blocked_or_escalated'], "
            "'executive_summary', 'key_findings' (lista de strings), 'proposed_actions' (lista de strings) "
            "y 'mitre_techniques_observed' (lista de strings con IDs normalizados)."
        )
        payload = json.dumps(
            {
                "directive": directive,
                "target": target,
                "reports_consolidation": reports,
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
        return FinalReport.model_validate(parsed)
    except Exception:
        return None

def report_agent_node(state: AtomumGraphState) -> Dict[str, Any]:
    """Nodo de LangGraph para el agente Report."""
    directive = state.directive.strip()
    target = state.target
    reports_context = _extract_reports_context(state)
    
    report = _llm_final_report(directive, target, reports_context)
    source = "gemini_llm" if report else "deterministic_fallback"
    
    if not report:
        report = _fallback_final_report(directive, target, reports_context)
        
    finding_entry = {
        "agent": "report_agent",
        "source": source,
        "status": report.status,
        "report": report.model_dump(),
    }
    
    return {
        "findings": [*state.findings, finding_entry],
        "next_agent": route_after_planner(state),
        "iteration": state.iteration + 1,
    }
