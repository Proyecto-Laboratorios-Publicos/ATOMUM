from __future__ import annotations

from enum import Enum
from typing import Any

__all__ = ["MitreTactic"]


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

    def __init__(self, value: str, tactic_id: str, order: int) -> None:
        self._value_ = value
        self.tactic_id = tactic_id
        self.order = order

    @property
    def id(self) -> str:
        return self.tactic_id

    @classmethod
    def from_id(cls, tactic_id: str | None) -> MitreTactic | None:
        if not isinstance(tactic_id, str):
            return None
        normalized = tactic_id.strip().upper()
        if not normalized:
            return None
        for member in cls:
            if member.tactic_id.upper() == normalized:
                return member
        return None

    @classmethod
    def from_name(cls, name: str | None) -> MitreTactic | None:
        if not isinstance(name, str):
            return None
        normalized = name.strip().lower()
        if not normalized:
            return None
        for member in cls:
            if member.value.lower() == normalized or member.name.lower() == normalized:
                return member
        return None

    @classmethod
    def all_ids(cls) -> list[str]:
        return [member.tactic_id for member in cls]

    @classmethod
    def all_names(cls) -> list[str]:
        return [member.value for member in cls]

    def to_dict(self) -> dict[str, Any]:
        return {
            "enum_name": self.name,
            "id": self.tactic_id,
            "name": self.value,
            "order": self.order,
        }

    def __str__(self) -> str:
        return f"{self.value} ({self.tactic_id})"
