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

ReviewDecision = Literal["approve", "needs_hardening", "block_or_escalate"]

class SecurityControlCheck(BaseModel):
    """Verificación puntual de control o riesgo de seguridad."""
    check_id: str = Field(..., description="Identificador del control, ej. SEC-1")
    area: str = Field(..., description="Área auditada: alcance, secretos, red, ejecución o trazabilidad")
    status: Literal["pass", "warning", "fail"] = Field(default="warning", description="Resultado de la auditoría")
    finding: str = Field(..., description="Observación técnica concreta")
    required_action: str = Field(..., description="Acción recomendada o requisito para avanzar")

class SecurityReviewReport(BaseModel):
    """Reporte estructurado generado por el agente Security Reviewer."""
    target: Optional[str] = None
    decision: ReviewDecision
    checks: List[SecurityControlCheck] = Field(default_factory=list)
    summary: str

def _extract_prior_findings(state: AtomumGraphState) -> Dict[str, Any]:
    """Consolida hallazgos generados por agentes previos en el estado."""
    prior_findings: Dict[str, Any] = {}
    for finding in state.findings:
        agent = finding.get("agent")
        if agent:
            prior_findings[agent] = finding.get("report")
    return prior_findings

def _fallback_security_review(directive: str, target: Optional[str], prior_findings: Dict[str, Any]) -> SecurityReviewReport:
    """Genera un reporte de revisión de seguridad de respaldo determinístico."""
    return SecurityReviewReport(
        target=target,
        decision="needs_hardening",
        summary="Revisión de seguridad generada mediante respaldo determinístico debido a indisponibilidad del LLM o falla en la inferencia.",
    )

def _llm_security_review(directive: str, target: Optional[str], prior_findings: Dict[str, Any]) -> Optional[SecurityReviewReport]:
    """Usa Gemini para realizar la revisión de seguridad si hay API key configurada."""
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        return None
    try:
        from google import genai
        from google.genai import types

        client = genai.Client(api_key=api_key)
        model = settings.MODEL_NAME
        system_prompt = (
            "Eres el agente Security Reviewer de ATOMUM. Recibes la directiva, el objetivo y los "
            "hallazgos previos de otros agentes (Threat Intel, Vuln Analyst). "
            "Devuelve ÚNICAMENTE un JSON válido con: 'target', 'decision' ['approve', 'needs_hardening', 'block_or_escalate'], "
            "'checks' (lista de objetos SecurityControlCheck) y 'summary'."
        )
        payload = json.dumps(
            {
                "directive": directive,
                "target": target,
                "prior_findings": prior_findings,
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
        return SecurityReviewReport.model_validate(parsed)
    except Exception:
        return None

def security_reviewer_node(state: AtomumGraphState) -> Dict[str, Any]:
    """Nodo de LangGraph para el agente Security Reviewer."""
    directive = state.directive.strip()
    target = state.target
    prior_findings = _extract_prior_findings(state)
    
    report = _llm_security_review(directive, target, prior_findings)
    source = "gemini_llm" if report else "deterministic_fallback"
    
    if not report:
        report = _fallback_security_review(directive, target, prior_findings)
        
    finding_entry = {
        "agent": "security_reviewer",
        "source": source,
        "target": report.target,
        "decision": report.decision,
        "checks_count": len(report.checks),
        "report": report.model_dump(),
    }
    
    return {
        "findings": [*state.findings, finding_entry],
        "next_agent": route_after_planner(state),
        "iteration": state.iteration + 1,
    }
