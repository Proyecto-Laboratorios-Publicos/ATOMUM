from __future__ import annotations

from enum import Enum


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
        return self.technique_id

    @classmethod
    def from_id(cls, technique_id: str) -> MitreTechnique | None:
        normalized = technique_id.strip().upper()
        for member in cls:
            if member.technique_id == normalized:
                return member
        return None

    @classmethod
    def from_name(cls, name: str) -> MitreTechnique | None:
        normalized = name.strip().lower()
        for member in cls:
            if member.value.lower() == normalized or member.name.lower() == normalized:
                return member
        return None

    @classmethod
    def for_tactic(cls, tactic: str) -> list[MitreTechnique]:
        target = tactic.strip().lower()
        return [member for member in cls if member.tactic.lower() == target]

    @classmethod
    def all_ids(cls) -> list[str]:
        return [member.technique_id for member in cls]

    def __str__(self) -> str:
        return f"{self.value} ({self.technique_id})"
