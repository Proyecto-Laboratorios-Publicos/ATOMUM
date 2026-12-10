from __future__ import annotations

from collections.abc import Iterable

from security.mitre.tactics import MitreTactic
from security.mitre.techniques import MitreTechnique


class MitreMapping:
    """Gestiona el mapeo en memoria entre tácticas y técnicas de MITRE ATT&CK
    para las reglas de detección y correlación del SOC autónomo, sin archivos satélite.
    """

    def __init__(self) -> None:
        self.mappings: dict[str, list[str]] = {
            MitreTactic.INITIAL_ACCESS.id: [
                MitreTechnique.EXPLOIT_PUBLIC_FACING_APPLICATION.id,
            ],
            MitreTactic.PERSISTENCE.id: [
                MitreTechnique.VALID_ACCOUNTS.id,
                MitreTechnique.ACCOUNT_MANIPULATION.id,
                MitreTechnique.CREATE_OR_MODIFY_SYSTEM_PROCESS.id,
                MitreTechnique.BOOT_OR_LOGON_AUTORUN_EXECUTION.id,
            ],
            MitreTactic.PRIVILEGE_ESCALATION.id: [
                MitreTechnique.EXPLOITATION_FOR_PRIVILEGE_ESCALATION.id,
                MitreTechnique.VALID_ACCOUNTS.id,
            ],
            MitreTactic.DEFENSE_EVASION.id: [
                MitreTechnique.MODIFY_REGISTRY.id,
                MitreTechnique.IMPAIR_DEFENSES.id,
                MitreTechnique.OBFUSCATED_FILES_OR_INFORMATION.id,
                MitreTechnique.WEAKEN_ENCRYPTION.id,
            ],
            MitreTactic.CREDENTIAL_ACCESS.id: [
                MitreTechnique.OS_CREDENTIAL_DUMPING.id,
                MitreTechnique.ADVERSARY_IN_THE_MIDDLE.id,
            ],
            MitreTactic.DISCOVERY.id: [
                MitreTechnique.NETWORK_SERVICE_DISCOVERY.id,
                MitreTechnique.SYSTEM_INFORMATION_DISCOVERY.id,
                MitreTechnique.QUERY_REGISTRY.id,
            ],
            MitreTactic.COLLECTION.id: [
                MitreTechnique.NETWORK_SNIFFING.id,
            ],
        }

    @staticmethod
    def _normalize_id(item_id: str | None) -> str:
        if not isinstance(item_id, str):
            return ""
        return item_id.strip().upper()

    def get_techniques(self, tactic_id: str) -> list[str]:
        """Obtiene una copia de las técnicas mapeadas a una táctica específica."""
        normalized_tactic = self._normalize_id(tactic_id)
        if not normalized_tactic:
            return []
        return list(self.mappings.get(normalized_tactic, []))

    def get_technique_objects(self, tactic_id: str) -> list[MitreTechnique]:
        """Resuelve las técnicas mapeadas a una táctica como instancias de MitreTechnique."""
        resolved: list[MitreTechnique] = []
        for tech_id in self.get_techniques(tactic_id):
            tech = MitreTechnique.from_id(tech_id)
            if tech is not None and tech not in resolved:
                resolved.append(tech)
        return resolved

    def map_tactic_to_technique(self, tactic_id: str, technique_id: str) -> bool:
        """Verifica si una técnica pertenece a una táctica dada."""
        normalized_tactic = self._normalize_id(tactic_id)
        normalized_technique = self._normalize_id(technique_id)
        if not normalized_tactic or not normalized_technique:
            return False
        return normalized_technique in self.mappings.get(normalized_tactic, [])

    def get_tactics_for_technique(self, technique_id: str) -> list[str]:
        """Devuelve los IDs de tácticas que incluyen una técnica dada."""
        normalized_technique = self._normalize_id(technique_id)
        if not normalized_technique:
            return []
        return [
            tactic_id
            for tactic_id, techniques in self.mappings.items()
            if normalized_technique in techniques
        ]

    def add_mapping(self, tactic_id: str, technique_ids: Iterable[str]) -> None:
        """Agrega o amplía relaciones táctica-técnica en memoria sin duplicados."""
        normalized_tactic = self._normalize_id(tactic_id)
        if not normalized_tactic:
            return

        current = self.mappings.setdefault(normalized_tactic, [])
        for raw_id in technique_ids:
            normalized_technique = self._normalize_id(raw_id)
            if normalized_technique and normalized_technique not in current:
                current.append(normalized_technique)

    def remove_mapping(self, tactic_id: str, technique_id: str) -> bool:
        """Elimina una técnica específica de una táctica si existe."""
        normalized_tactic = self._normalize_id(tactic_id)
        normalized_technique = self._normalize_id(technique_id)
        current = self.mappings.get(normalized_tactic)
        if not current or normalized_technique not in current:
            return False
        current.remove(normalized_technique)
        return True
