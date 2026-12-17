from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from core.governance import GovernanceController, ScopePolicy
from memory.procedural.playbook import Playbook, PlaybookStep
from memory.procedural.procedural_memory_manager import ProceduralMemoryManager
from memory.procedural.store import ProceduralMemoryStore


@pytest.fixture
def sample_playbook() -> Playbook:
    """Crea un playbook de contención de ejemplo para pruebas unitarias."""
    step1 = PlaybookStep(
        step_id="STEP-1",
        action="isolate_host",
        description="Isolate the affected host from the network.",
        expected_outcome="Host isolated.",
    )
    return Playbook(
        playbook_id="PB-001",
        title="Host Isolation Playbook",
        description="Standard procedure to isolate a compromised host.",
        category="Contención",
        steps=[step1],
        tags=["security", "incident-response"],
    )


@pytest.mark.asyncio
async def test_procedural_memory_manager_integration(sample_playbook: Playbook) -> None:
    """Valida guardado y recuperación de playbooks con Redis y Postgres mockeados."""
    mock_now = datetime.now(timezone.utc)

    mock_cursor = MagicMock()
    mock_cursor.__enter__.return_value = mock_cursor
    mock_cursor.__exit__.return_value = None
    mock_cursor.fetchone.return_value = (
        "PB-001",
        "Host Isolation Playbook",
        "Standard procedure to isolate a compromised host.",
        "Contención",
        [
            {
                "step_id": "STEP-1",
                "action": "isolate_host",
                "description": "Isolate the affected host from the network.",
                "expected_outcome": "Host isolated.",
            }
        ],
        ["security", "incident-response"],
        mock_now,
    )

    mock_conn = MagicMock()
    mock_conn.__enter__.return_value = mock_conn
    mock_conn.__exit__.return_value = None
    mock_conn.cursor.return_value = mock_cursor

    mock_redis = MagicMock()
    mock_redis.get.return_value = None

    _ = GovernanceController(ScopePolicy())

    with (
        patch("memory.procedural.store.psycopg2.connect", return_value=mock_conn),
        patch("redis.Redis", return_value=mock_redis),
    ):
        store = ProceduralMemoryStore()
        memory_manager = ProceduralMemoryManager(store)

        await memory_manager.save_playbook(sample_playbook)
        retrieved_playbook = await memory_manager.get_playbook("PB-001")

    assert retrieved_playbook is not None
    assert retrieved_playbook.playbook_id == "PB-001"
    assert retrieved_playbook.title == "Host Isolation Playbook"
    assert retrieved_playbook.category == "Contención"
    assert retrieved_playbook.tags == ["security", "incident-response"]
    assert len(retrieved_playbook.steps) == 1
    assert retrieved_playbook.steps[0].step_id == "STEP-1"
    assert retrieved_playbook.steps[0].action == "isolate_host"
