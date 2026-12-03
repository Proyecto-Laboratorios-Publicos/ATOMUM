from __future__ import annotations
import ipaddress
import json
import os
import re
from typing import Any, Dict, List, Literal, Optional
from atomum.core.config import settings
from pydantic import BaseModel, Field, field_validator
from security.mitre import MitreTactic
from autonomous_loop.agents.planner import (
    AtomumGraphState,
    PlannerTask,
    route_after_planner,
)

class ThreatIntelReport(BaseModel):
    """Resumen estructurado de inteligencia de amenazas para el objetivo."""
    target_type: Literal[
        "ipv4", "ipv6", "domain_or_url", "repository_or_code", "general"
    ] = Field(default="general", description="Clasificación técnica del objetivo")
    exposure_surface: List[str] = Field(
        default_factory=list,
        description="Superficies o vectores relevantes a considerar",
    )
    risk_level: Literal["low", "medium", "high", "unknown"] = Field(
        default="medium",
        description="Nivel preliminar de exposición/riesgo contextual",
    )
    mitre_tactics: Optional[List[str]] = Field(
        default=None,
        description="IDs de las tácticas de MITRE ATT&CK asociadas, ej. TA0001",
    )
    summary: str = Field(..., description="Resumen descriptivo del perfil de amenaza identificado")

def _classify_target(target: Optional[str]) -> str:
    """Clasifica el objetivo en función de su formato técnico."""
    if not target:
        return "general"
    
    # Limpieza básica
    clean_target = target.strip()
    
    # Intento de parsear como IP
    try:
        ip = ipaddress.ip_address(clean_target)
        return "ipv4" if ip.version == 4 else "ipv6"
    except ValueError:
        pass
    
    # URLs o repositorios
    if re.match(r'^https?://', clean_target):
        if "github.com" in clean_target or "gitlab.com" in clean_target:
            return "repository_or_code"
        return "domain_or_url"
    
    # Dominios simples
    if re.match(r'^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', clean_target):
        return "domain_or_url"
        
    return "general"

def _fallback_threat_intel(directive: str, target: Optional[str]) -> ThreatIntelReport:
    """Genera un reporte de inteligencia de amenazas de respaldo determinístico."""
    return ThreatIntelReport(
        target_type=_classify_target(target),
        exposure_surface=["default_endpoint"],
        risk_level="medium",
        summary="Revisión de inteligencia generada mediante respaldo determinístico debido a indisponibilidad del LLM o falla en la inferencia.",
    )

def _llm_threat_intel_enrichment(directive: str, target: Optional[str], tasks: List[PlannerTask]) -> Optional[ThreatIntelReport]:
    """Enriquece el relevamiento de Threat Intel usando Gemini si está disponible."""
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        return None
    try:
        from google import genai
        from google.genai import types

        client = genai.Client(api_key=api_key)
        model = settings.MODEL_NAME
        system_prompt = (
            "Eres el agente Threat Intel de ATOMUM. Analizas la directiva inicial y el objetivo técnico. "
            "Devuelve ÚNICAMENTE un JSON válido con: 'target_type' ['ipv4'|'ipv6'|'domain_or_url'|'repository_or_code'|'general'], "
            "'exposure_surface' (lista de strings), 'risk_level' ['low'|'medium'|'high'|'unknown'], "
            "'mitre_tactics' (lista de strings con IDs normalizados que apliquen, ej. TA0001) y 'summary'."
        )
        payload = json.dumps(
            {
                "directive": directive,
                "target": target,
                "tasks": [t.model_dump() for t in tasks],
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
        return ThreatIntelReport.model_validate(parsed)
    except Exception:
        return None

def threat_intel_node(state: AtomumGraphState) -> Dict[str, Any]:
    """Nodo principal de Threat Intel dentro del flujo de ATOMUM."""
    directive = state.directive.strip()
    target = state.target
    plan = state.plan
    
    report = _llm_threat_intel_enrichment(directive, target, plan)
    source = "gemini_llm" if report else "deterministic_fallback"
    
    if not report:
        report = _fallback_threat_intel(directive, target)
        
    finding_entry = {
        "agent": "threat_intel",
        "source": source,
        "target_type": report.target_type,
        "risk_level": report.risk_level,
        "report": report.model_dump(),
    }
    
    return {
        "findings": [*state.findings, finding_entry],
        "next_agent": route_after_planner(state),
        "iteration": state.iteration + 1,
    }
