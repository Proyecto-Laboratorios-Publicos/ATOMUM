from typing import Dict, List, Optional
from security.mitre.mappings import MitreMapping
from security.mitre.tactics import MitreTactic
from security.mitre.techniques import MitreTechnique


class SecurityAnalyzer:
    """Orquestador central para el análisis de seguridad basado en MITRE ATT&CK.

    Este componente correlaciona técnicas detectadas con sus tácticas
    correspondientes para entender la fase del ataque.
    """

    def __init__(self) -> None:
        self.mapping = MitreMapping()

    def analyze_event(self, technique_id: str) -> Dict[str, any]:
        """Analiza una técnica detectada y devuelve un reporte con las tácticas asociadas.

        Args:
            technique_id: ID de la técnica de MITRE ATT&CK (ej. 'T1003').

        Returns:
            Un diccionario con el estado del análisis, técnicas y tácticas mapedas.
        """
        associated_tactics = []
        # En una arquitectura real, iteraríamos por todas las tácticas registradas
        # para ver a cuál pertenece la técnica proporcionada.
        for tactic in MitreTactic:
            if self.mapping.map_tactic_to_technique(tactic.id, technique_id):
                associated_tactics.append(str(tactic))

        return {
            "technique_id": technique_id,
            "tactics": associated_tactics,
            "status": "threat_identified" if associated_tactics else "unknown_technique",
        }

    def get_mitigation_recommendation(self, technique_id: str) -> str:
        """Obtiene una recomendación de mitigación preliminar basada en la técnica detectada."""
        # Esta lógica se puede expandir integrando un módulo de recomendaciones.
        return f"Revisar controles de detección y mitigación para la técnica {technique_id} según el marco MITRE ATT&CK."
