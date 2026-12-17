from __future__ import annotations

from enum import Enum
from typing import Any

from security.mitre.tactics import MitreTactic

__all__ = ["MitreTechnique"]


def _normalize_label(text: str) -> str:
    return " ".join(text.strip().lower().replace("_", " ").replace("-", " ").split())


class MitreTechnique(Enum):
    """Técnicas principales de MITRE ATT&CK normalizadas en memoria para escaneo y SOC."""

    # Discovery & Reconnaissance
    NETWORK_SERVICE_DISCOVERY = ("Network Service Discovery", "T1046", "Discovery")
    SYSTEM_INFORMATION_DISCOVERY = ("System Information Discovery", "T1082", "Discovery")
    QUERY_REGISTRY = ("Query Registry", "T1012", "Discovery")

    # Initial Access & Persistence
    EXPLOIT_PUBLIC_FACING_APPLICATION = (
        "Exploit Public-Facing Application",
        "T1190",
        "Initial Access",
    )
    VALID_ACCOUNTS = ("Valid Accounts", "T1078", "Persistence")
    ACCOUNT_MANIPULATION = ("Account Manipulation", "T1098", "Persistence")
    CREATE_OR_MODIFY_SYSTEM_PROCESS = (
        "Create or Modify System Process",
        "T1543",
        "Persistence",
    )
    BOOT_OR_LOGON_AUTORUN_EXECUTION = (
        "Boot or Logon Autostart Execution",
        "T1547",
        "Persistence",
    )

    # Privilege Escalation & Defense Evasion
    EXPLOITATION_FOR_PRIVILEGE_ESCALATION = (
        "Exploitation for Privilege Escalation",
        "T1068",
        "Privilege Escalation",
    )
    MODIFY_REGISTRY = ("Modify Registry", "T1112", "Defense Evasion")
    IMPAIR_DEFENSES = ("Impair Defenses", "T1562", "Defense Evasion")
    OBFUSCATED_FILES_OR_INFORMATION = (
        "Obfuscated Files or Information",
        "T1027",
        "Defense Evasion",
    )
    WEAKEN_ENCRYPTION = ("Weaken Encryption", "T1600", "Defense Evasion")

    # Credential Access & Collection
    OS_CREDENTIAL_DUMPING = ("OS Credential Dumping", "T1003", "Credential Access")
    ADVERSARY_IN_THE_MIDDLE = (
        "Adversary-in-the-Middle",
        "T1557",
        "Credential Access",
    )
    NETWORK_SNIFFING = ("Network Sniffing", "T1040", "Collection")

    def __init__(self, value: str, technique_id: str, tactic: str) -> None:
        self._value_ = value
        self.technique_id = technique_id
        self.tactic = tactic

    @property
    def id(self) -> str:
        """Devuelve el identificador oficial de la técnica (por ejemplo, 'T1046')."""
        return self.technique_id

    @property
    def tactic_enum(self) -> MitreTactic | None:
        """Devuelve la instancia de MitreTactic asociada si coincide con el catálogo."""
        return MitreTactic.parse(self.tactic)

    @classmethod
    def from_id(cls, technique_id: str | None) -> MitreTechnique | None:
        """Busca una técnica por su ID MITRE (por ejemplo, 'T1046')."""
        if not isinstance(technique_id, str):
            return None
        normalized = technique_id.strip().upper()
        if not normalized:
            return None
        for member in cls:
            if member.technique_id.upper() == normalized:
                return member
        return None

    @classmethod
    def from_name(cls, name: str | None) -> MitreTechnique | None:
        """Busca una técnica por nombre legible o nombre de miembro del Enum."""
        if not isinstance(name, str):
            return None
        normalized = _normalize_label(name)
        if not normalized:
            return None
        for member in cls:
            if (
                _normalize_label(member.value) == normalized
                or _normalize_label(member.name) == normalized
            ):
                return member
        return None

    @classmethod
    def parse(cls, value: MitreTechnique | str | None) -> MitreTechnique | None:
        """Resuelve una técnica desde una instancia, un ID ('T1046') o un nombre."""
        if isinstance(value, cls):
            return value
        if not isinstance(value, str):
            return None
        return cls.from_id(value) or cls.from_name(value)

    @classmethod
    def for_tactic(cls, tactic: MitreTactic | str | None) -> list[MitreTechnique]:
        """Devuelve las técnicas asociadas a una táctica (por MitreTactic, ID o nombre)."""
        if tactic is None:
            return []

        resolved_tactic = MitreTactic.parse(tactic)
        if resolved_tactic is not None:
            target = _normalize_label(resolved_tactic.tactic_name)
            return [
                member
                for member in cls
                if _normalize_label(member.tactic) == target
                or member.tactic_enum == resolved_tactic
            ]

        if not isinstance(tactic, str):
            return []
        target = _normalize_label(tactic)
        if not target:
            return []
        return [member for member in cls if _normalize_label(member.tactic) == target]

    @classmethod
    def search(cls, query: str | None) -> list[MitreTechnique]:
        """Busca técnicas por coincidencia parcial en ID, nombre, enum o táctica."""
        if not isinstance(query, str):
            return []
        q = _normalize_label(query)
        if not q:
            return []
        return [
            member
            for member in cls
            if q in _normalize_label(member.technique_id)
            or q in _normalize_label(member.value)
            or q in _normalize_label(member.name)
            or q in _normalize_label(member.tactic)
        ]

    @classmethod
    def all_ids(cls) -> list[str]:
        """Devuelve la lista de IDs MITRE en el orden definido en el Enum."""
        return [member.technique_id for member in cls]

    @classmethod
    def all_tactics(cls) -> list[str]:
        """Devuelve la lista ordenada sin duplicados de tácticas presentes en el Enum."""
        tactics: list[str] = []
        for member in cls:
            if member.tactic not in tactics:
                tactics.append(member.tactic)
        return tactics

    def to_dict(self) -> dict[str, Any]:
        """Serializa la técnica a un diccionario estructurado."""
        tactic_obj = self.tactic_enum
        return {
            "enum_name": self.name,
            "id": self.technique_id,
            "name": self.value,
            "tactic": self.tactic,
            "tactic_id": tactic_obj.id if tactic_obj is not None else None,
        }

    def __str__(self) -> str:
        return f"{self.value} ({self.technique_id})"
