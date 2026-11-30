from enum import Enum
from typing import Tuple


class MitreTactic(Enum):
    """Representa las tácticas de MITRE ATT&CK con sus identificadores oficiales."""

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

    def __str__(self) -> str:
        return f"{self.value} ({self.tactic_id})"
