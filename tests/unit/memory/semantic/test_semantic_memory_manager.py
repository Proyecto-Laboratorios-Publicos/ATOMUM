from __future__ import annotations

import pytest

from core.governance import GovernanceController, ScopePolicy
from memory.semantic.assets import Asset
from memory.semantic.compliance import SecurityPolicy
from memory.semantic.incident_lessons import LessonLearned
from memory.semantic.semantic_memory_manager import SemanticMemoryManager
from memory.semantic.threat_intel import ThreatIntelligence


@pytest.fixture
def semantic_manager() -> SemanticMemoryManager:
    """Crea una instancia limpia de SemanticMemoryManager con gobernanza base."""
    policy = ScopePolicy()
    governance = GovernanceController(policy)
    return SemanticMemoryManager(governance)


def test_semantic_threat_intelligence_roundtrip(
    semantic_manager: SemanticMemoryManager,
) -> None:
    """Valida registro y recuperación de inteligencia de amenazas."""
    assert semantic_manager.get_threat("THREAT-NO-EXISTE") is None

    threat = ThreatIntelligence(
        threat_id="THREAT-001",
        name="Ransomware Prototype",
        actors=["APT-Group"],
        malware_families=["CryptoBlocker"],
    )
    semantic_manager.add_threat(threat)

    retrieved = semantic_manager.get_threat("THREAT-001")
    assert retrieved is not None
    assert retrieved.threat_id == "THREAT-001"
    assert retrieved.name == "Ransomware Prototype"
    assert "APT-Group" in retrieved.actors
    assert "CryptoBlocker" in retrieved.malware_families


def test_semantic_security_policy_roundtrip(
    semantic_manager: SemanticMemoryManager,
) -> None:
    """Valida registro y recuperación de políticas de cumplimiento y seguridad."""
    assert semantic_manager.get_policy("POL-NO-EXISTE") is None

    policy_doc = SecurityPolicy(
        policy_id="POL-001",
        title="Data Encryption Standard",
        description="Requires AES-256 for all at-rest data.",
        category="Encryption",
    )
    semantic_manager.add_policy(policy_doc)

    retrieved = semantic_manager.get_policy("POL-001")
    assert retrieved is not None
    assert retrieved.policy_id == "POL-001"
    assert retrieved.title == "Data Encryption Standard"
    assert retrieved.category == "Encryption"


def test_semantic_asset_registration_roundtrip(
    semantic_manager: SemanticMemoryManager,
) -> None:
    """Valida registro y recuperación de activos en memoria semántica."""
    assert semantic_manager.get_asset("ASSET-NO-EXISTE") is None

    asset = Asset(
        asset_id="ASSET-100",
        name="Production-DB",
        type="Database",
        criticality=5,
    )
    semantic_manager.register_asset(asset)

    retrieved = semantic_manager.get_asset("ASSET-100")
    assert retrieved is not None
    assert retrieved.asset_id == "ASSET-100"
    assert retrieved.name == "Production-DB"
    assert retrieved.type == "Database"
    assert retrieved.criticality == 5


def test_semantic_lesson_learned_logging(
    semantic_manager: SemanticMemoryManager,
) -> None:
    """Valida el registro y listado de lecciones aprendidas de incidentes."""
    assert semantic_manager.get_all_lessons() == []

    lesson = LessonLearned(
        lesson_id="LESSON-55",
        category="Incident Response",
        finding="Log truncation caused visibility gap.",
        recommendation="Implement real-time centralized logging.",
        preventive_measure="Configured alerts for log agent failure.",
    )
    semantic_manager.log_lesson(lesson)

    all_lessons = semantic_manager.get_all_lessons()
    assert len(all_lessons) == 1
    assert all_lessons[0].lesson_id == "LESSON-55"
    assert all_lessons[0].category == "Incident Response"
    assert all_lessons[0].finding == "Log truncation caused visibility gap."
    assert all_lessons[0].recommendation == "Implement real-time centralized logging."
    assert all_lessons[0].preventive_measure == "Configured alerts for log agent failure."
