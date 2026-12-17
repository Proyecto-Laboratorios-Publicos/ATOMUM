from __future__ import annotations

from enum import Enum
from typing import Any

__all__ = ["MitreTactic"]

_NAME_ALIASES: dict[str, str] = {
    "recon": "TA0043",
    "reconnaissance": "TA0043",
    "resource development": "TA0042",
    "resource-development": "TA0042",
    "resource_development": "TA0042",
    "initial access": "TA0001",
    "initial-access": "TA0001",
    "initial_access": "TA0001",
    "execution": "TA0002",
    "persistence": "TA0003",
    "privilege escalation": "TA0004",
    "privilege-escalation": "TA0004",
    "privilege_escalation": "TA0004",
    "defense evasion": "TA0005",
    "defense-evasion": "TA0005",
    "defense_evasion": "TA0005",
    "credential access": "TA0006",
    "credential-access": "TA0006",
    "credential_access": "TA0006",
    "discovery": "TA0007",
    "lateral movement": "TA0008",
    "lateral-movement": "TA0008",
    "lateral_movement": "TA0008",
    "collection": "TA0009",
    "command and control": "TA0011",
    "command-and-control": "TA0011",
    "command_and_control": "TA0011",
    "c2": "TA0011",
    "exfiltration": "TA0010",
    "impact": "TA0040",
}


class MitreTactic(Enum):
    """Tácticas de MITRE ATT&CK normalizadas en memoria para correlación y SOC."""

    RECONNAISSANCE = ("Reconnaissance", "TA0043", 1)
    RESOURCE_DEVELOPMENT = ("Resource Development", "TA0042", 2)
    INITIAL_ACCESS = ("Initial Access", "TA0001", 3)
    EXECUTION = ("Execution", "TA0002", 4)
    PERSISTENCE = ("Persistence", "TA0003", 5)
    PRIVILEGE_ESCALATION = ("Privilege Escalation", "TA0004", 6)
    DEFENSE_EVASION = ("Defense Evasion", "TA0005", 7)
    CREDENTIAL_ACCESS = ("Credential Access", "TA0006", 8)
    DISCOVERY = ("Discovery", "TA0007", 9)
    LATERAL_MOVEMENT = ("Lateral Movement", "TA0008", 10)
    COLLECTION = ("Collection", "TA0009", 11)
    COMMAND_AND_CONTROL = ("Command and Control", "TA0011", 12)
    EXFILTRATION = ("Exfiltration", "TA0010", 13)
    IMPACT = ("Impact", "TA0040", 14)

    def __init__(self, tactic_name: str, tactic_id: str, order: int) -> None:
        self._value_ = tactic_name
        self.tactic_id = tactic_id
        self.order = order

    @property
    def id(self) -> str:
        """Devuelve el identificador oficial de la táctica (por ejemplo, 'TA0043')."""
        return self.tactic_id

    @property
    def tactic_name(self) -> str:
        """Devuelve el nombre legible oficial de la táctica."""
        return str(self.value)

    @classmethod
    def _by_id_map(cls) -> dict[str, MitreTactic]:
        return {member.tactic_id.upper(): member for member in cls}

    @classmethod
    def from_id(cls, tactic_id: str | None) -> MitreTactic | None:
        """Busca una táctica por su ID MITRE (insensible a mayúsculas y espacios)."""
        if not isinstance(tactic_id, str):
            return None
        normalized = tactic_id.strip().upper()
        if not normalized:
            return None
        return cls._by_id_map().get(normalized)

    @classmethod
    def from_name(cls, name: str | None) -> MitreTactic | None:
        """Busca una táctica por nombre legible, nombre de enum o alias normalizado."""
        if not isinstance(name, str):
            return None
        normalized = " ".join(name.strip().lower().replace("_", " ").replace("-", " ").split())
        if not normalized:
            return None

        aliased_id = _NAME_ALIASES.get(normalized)
        if aliased_id:
            return cls.from_id(aliased_id)

        for member in cls:
            member_value_norm = " ".join(
                member.tactic_name.lower().replace("_", " ").replace("-", " ").split()
            )
            member_name_norm = " ".join(member.name.lower().replace("_", " ").split())
            if normalized in (member_value_norm, member_name_norm):
                return member

        return None

    @classmethod
    def parse(cls, value: MitreTactic | str | None) -> MitreTactic | None:
        """Resuelve una táctica desde una instancia, un ID ('TA0043') o un nombre."""
        if isinstance(value, cls):
            return value
        if not isinstance(value, str):
            return None
        return cls.from_id(value) or cls.from_name(value)

    @classmethod
    def ordered(cls) -> list[MitreTactic]:
        """Devuelve todas las tácticas ordenadas según su secuencia en el ciclo ATT&CK."""
        return sorted(cls, key=lambda member: member.order)

    @classmethod
    def all_ids(cls) -> list[str]:
        """Devuelve la lista de IDs MITRE en el orden definido en el Enum."""
        return [member.tactic_id for member in cls]

    @classmethod
    def all_names(cls) -> list[str]:
        """Devuelve la lista de nombres oficiales de tácticas."""
        return [member.tactic_name for member in cls]

    def to_dict(self) -> dict[str, Any]:
        """Serializa la táctica a un diccionario estructurado."""
        return {
            "enum_name": self.name,
            "id": self.tactic_id,
            "name": self.tactic_name,
            "order": self.order,
        }

    def __str__(self) -> str:
        return f"{self.tactic_name} ({self.tactic_id})"
