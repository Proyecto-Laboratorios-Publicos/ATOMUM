from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from security.mitre.tactics import MitreTactic
from security.mitre.techniques import MitreTechnique

__all__ = ["MitreMapping"]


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
    def _normalize_id(item: str | MitreTactic | MitreTechnique | None) -> str:
        """Normaliza una táctica o técnica (instancia, ID o nombre) a identificador en mayúsculas."""
        if item is None:
            return ""
        if isinstance(item, (MitreTactic, MitreTechnique)):
            return item.id.strip().upper()
        if not isinstance(item, str):
            return ""

        parsed_tech = MitreTechnique.parse(item)
        if parsed_tech is not None:
            return parsed_tech.id.strip().upper()

        parsed_tactic = MitreTactic.parse(item)
        if parsed_tactic is not None:
            return parsed_tactic.id.strip().upper()

        return item.strip().upper()

    def _resolve_tactic_key(self, tactic: str | MitreTactic | None) -> str:
        """Resuelve una táctica a su clave normalizada (por ejemplo, 'TA0007')."""
        if isinstance(tactic, MitreTactic):
            return tactic.id.strip().upper()
        if not isinstance(tactic, str):
            return ""

        parsed = MitreTactic.parse(tactic)
        if parsed is not None:
            return parsed.id.strip().upper()

        normalized = tactic.strip().upper()
        if not normalized:
            return ""
        return normalized

    def get_techniques(self, tactic_id: str | MitreTactic) -> list[str]:
        """Obtiene una copia de las técnicas mapeadas a una táctica específica."""
        resolved_tactic = self._resolve_tactic_key(tactic_id)
        if not resolved_tactic:
            return []
        return list(self.mappings.get(resolved_tactic, []))

    def get_technique_objects(self, tactic_id: str | MitreTactic) -> list[MitreTechnique]:
        """Resuelve las técnicas mapeadas a una táctica como instancias de MitreTechnique."""
        resolved: list[MitreTechnique] = []
        for tech_id in self.get_techniques(tactic_id):
            tech = MitreTechnique.from_id(tech_id)
            if tech is not None and tech not in resolved:
                resolved.append(tech)
        return resolved

    def map_tactic_to_technique(
        self,
        tactic_id: str | MitreTactic,
        technique_id: str | MitreTechnique,
    ) -> bool:
        """Verifica si una técnica pertenece a una táctica dada."""
        resolved_tactic = self._resolve_tactic_key(tactic_id)
        normalized_technique = self._normalize_id(technique_id)
        if not resolved_tactic or not normalized_technique:
            return False
        return normalized_technique in self.mappings.get(resolved_tactic, [])

    def get_tactics_for_technique(self, technique_id: str | MitreTechnique) -> list[str]:
        """Devuelve los IDs de tácticas que incluyen una técnica dada."""
        normalized_technique = self._normalize_id(technique_id)
        if not normalized_technique:
            return []
        return [
            tactic_id
            for tactic_id, techniques in self.mappings.items()
            if normalized_technique in techniques
        ]

    def add_mapping(
        self,
        tactic_id: str | MitreTactic,
        technique_ids: Iterable[str | MitreTechnique],
    ) -> None:
        """Agrega o amplía relaciones táctica-técnica en memoria sin duplicados."""
        resolved_tactic = self._resolve_tactic_key(tactic_id)
        if not resolved_tactic or not isinstance(technique_ids, Iterable):
            return

        current = self.mappings.setdefault(resolved_tactic, [])
        for raw_id in technique_ids:
            normalized_technique = self._normalize_id(raw_id)
            if normalized_technique and normalized_technique not in current:
                current.append(normalized_technique)

    def remove_mapping(
        self,
        tactic_id: str | MitreTactic,
        technique_id: str | MitreTechnique,
    ) -> bool:
        """Elimina una técnica específica de una táctica si existe."""
        resolved_tactic = self._resolve_tactic_key(tactic_id)
        normalized_technique = self._normalize_id(technique_id)
        current = self.mappings.get(resolved_tactic)
        if not current or normalized_technique not in current:
            return False
        current.remove(normalized_technique)
        return True

    def all_tactics(self) -> list[str]:
        """Devuelve la lista ordenada de IDs de tácticas registradas."""
        return list(self.mappings.keys())

    def all_techniques(self) -> list[str]:
        """Devuelve todas las técnicas únicas mapeadas preservando orden."""
        seen: list[str] = []
        for techs in self.mappings.values():
            for tech_id in techs:
                if tech_id not in seen:
                    seen.append(tech_id)
        return seen

    def to_dict(self) -> dict[str, Any]:
        """Serializa el mapa táctica -> técnicas a un diccionario copiado."""
        return {tactic_id: list(techs) for tactic_id, techs in self.mappings.items()}
