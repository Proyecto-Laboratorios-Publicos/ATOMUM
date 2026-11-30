
from enum import Enum
from typing import Tuple


class MitreTechnique(Enum):
    """Representa técnicas críticas de MITRE ATT&CK con sus identificadores oficiales junto a nombres descriptivos."""

    # Persistence
    ACCOUNT_MANIPULATION = ("Account Manipulation", "T1098")
    CREATE_OR_MODIFY_SYSTEM_PROCESS = (
        "Create or Modify System Process",
        "T1543",
    )
    BOOT_OR_LOGON_AUTORUN_EXECUTION = (
        "Boot or Logon Autostart Execution",
        "T1547",
    )

    # Privilege Escalation
    VALID_ACCOUNTS = ("Valid Accounts", "T1078")
    EXPLOITATION_FOR_PRIVILEGE_ESCALATION = (
        "Exploitation for Privilege Escalation",
        "T1068",
    )

    # Defense Evasion
    MODIFY_REGISTRY = ("Modify Registry", "T1112")
    IMPAIR_DEFENSES = ("Impair Defenses", "T1562")
    OBFUSCATED_FILES_OR_INFORMATION = (
        "Obfuscated Files or Information",
        "T1027",
    )

    # Discovery
    SYSTEM_INFORMATION_DISCOVERY = ("System Information Discovery", "T1082")
    QUERY_REGISTRY = ("Query Registry", "T1012")

    def __init__(self, value: str, technique_id: str) -> None:
        self._value_ = value
        self.technique_id = technique_id

    @property
    def id(self) -> str:
        return self.technique_id

    def __str__(self) -> str:
        return f"{self.value} ({self.technique_id})"
