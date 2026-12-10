from __future__ import annotations

from typing import Any

from security.mitre.mappings import MitreMapping
from security.mitre.tactics import MitreTactic
from security.mitre.techniques import MitreTechnique


class SecurityAnalyzer:
    """Orquestador central para el análisis de seguridad basado en MITRE ATT&CK.

    Correlaciona técnicas detectadas con sus tácticas correspondientes en memoria,
    sin depender de archivos satélite externos.
    """

    def __init__(self, mapping: MitreMapping | None = None) -> None:
        self.mapping = mapping if mapping is not None else MitreMapping()

    @staticmethod
    def _normalize_technique_id(technique_id: str | None) -> str:
        if not isinstance(technique_id, str):
            return ""
        return technique_id.strip().upper()

    def analyze_event(self, technique_id: str) -> dict[str, Any]:
        """Analiza una técnica detectada y devuelve un reporte con las tácticas asociadas.

        Args:
            technique_id: ID de la técnica de MITRE ATT&CK (ej. 'T1046', 'T1003', 'T1600').

        Returns:
            Un diccionario con el ID normalizado, técnica (si está registrada),
            tácticas asociadas y estado del análisis.
        """
        normalized_id = self._normalize_technique_id(technique_id)
        if not normalized_id:
            return {
                "technique_id": "",
                "technique_name": None,
                "tactics": [],
                "tactic_ids": [],
                "status": "invalid_technique",
            }

        technique = MitreTechnique.from_id(normalized_id)

        associated_tactics: list[str] = []
        associated_tactic_ids: list[str] = []

        for tactic in MitreTactic:
            mapped = self.mapping.map_tactic_to_technique(tactic.id, normalized_id)
            tactic_matches = bool(mapped) or (
                technique is not None and technique.tactic.lower() == tactic.value.lower()
            )
            if tactic_matches:
                tactic_label = str(tactic)
                if tactic_label not in associated_tactics:
                    associated_tactics.append(tactic_label)
                if tactic.id not in associated_tactic_ids:
                    associated_tactic_ids.append(tactic.id)

        return {
            "technique_id": normalized_id,
            "technique_name": technique.value if technique is not None else None,
            "tactics": associated_tactics,
            "tactic_ids": associated_tactic_ids,
            "status": "threat_identified" if associated_tactics else "unknown_technique",
        }

    def analyze_events(self, technique_ids: list[str]) -> list[dict[str, Any]]:
        """Analiza una secuencia de técnicas de forma determinista sin duplicar resultados."""
        results: list[dict[str, Any]] = []
        seen: set[str] = set()
        for raw_id in technique_ids:
            normalized = self._normalize_technique_id(raw_id)
            if normalized in seen:
                continue
            seen.add(normalized)
            results.append(self.analyze_event(raw_id))
        return results

    def get_mitigation_recommendation(self, technique_id: str) -> str:
        """Obtiene una recomendación de mitigación preliminar basada en la técnica detectada."""
        normalized_id = self._normalize_technique_id(technique_id)
        if not normalized_id:
            return "Proporcionar un identificador válido de técnica MITRE ATT&CK para evaluar mitigaciones."

        technique = MitreTechnique.from_id(normalized_id)
        if technique is not None:
            return (
                f"Revisar controles de detección y mitigación para {technique.value} "
                f"({technique.id}) bajo la táctica {technique.tactic} según MITRE ATT&CK."
            )
        return (
            f"Revisar controles de detección y mitigación para la técnica {normalized_id} "
            "según el marco MITRE ATT&CK."
        )
