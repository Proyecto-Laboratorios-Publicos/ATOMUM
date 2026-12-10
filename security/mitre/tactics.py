from enum import Enum
from typing import TYPE_CHECKING, Optional

if TYPE_CHECKING:
    from .techniques import MitreTechnique


class MitreTactic(Enum):
    """Representa las tácticas oficiales de MITRE ATT&CK con sus identificadores."""

    RECONNAISSANCE = ("Reconnaissance", "TA0043")
    RESOURCE_DEVELOPMENT = ("Resource Development", "TA0042")
    INITIAL_ACCESS = ("Initial Access", "TA0001")
    EXECUTION = ("Execution", "TA0002")
    PERSISTENCE = ("Persistence", "TA0003")
    PRIVILEGE_ESCALATION = ("Privilege Escalation", "TA0004")
    DEFENSE_EVASION = ("Defense Evasion", "TA0005")
    CREDENTIAL_ACCESS = ("Credential Access", "TA0006")
    DISCOVERY = ("Discovery", "TA0007")
    LATERAL_MOVEMENT = ("Lateral Movement", "TA0008")
    COLLECTION = ("Collection", "TA0009")
    COMMAND_AND_CONTROL = ("Command and Control", "TA0011")
    EXFILTRATION = ("Exfiltration", "TA0010")
    IMPACT = ("Impact", "TA0040")

    def __init__(self, value: str, tactic_id: str) -> None:
        self._value_ = value
        self.tactic_id = tactic_id

    @property
    def id(self) -> str:
        return self.tactic_id

    @classmethod
    def from_id(cls, tactic_id: str) -> Optional["MitreTactic"]:
        normalized = tactic_id.strip().upper()
        for member in cls:
            if member.tactic_id == normalized:
                return member
        return None

    @classmethod
    def from_name(cls, name: str) -> Optional["MitreTactic"]:
        normalized = name.strip().lower()
        for member in cls:
            if member.value.lower() == normalized or member.name.lower() == normalized:
                return member
        return None

    def techniques(self) -> list["MitreTechnique"]:
        from .techniques import MitreTechnique

        return MitreTechnique.for_tactic(self.value)

    def __str__(self) -> str:
        return f"{self.value} ({self.tactic_id})"
