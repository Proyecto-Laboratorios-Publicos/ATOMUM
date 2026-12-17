from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from memory.episodic.context_manager import EpisodicMemoryContextManager
from memory.episodic.models import EpisodicEvent
from memory.episodic.store import EpisodicMemoryStore


@pytest.fixture
def episodic_manager() -> tuple[EpisodicMemoryContextManager, MagicMock]:
    """Provee un EpisodicMemoryContextManager con un store asíncrono mockeado."""
    mock_store = MagicMock(spec=EpisodicMemoryStore)
    mock_store.save_event = AsyncMock(return_value=True)
    mock_store.query_events = AsyncMock(return_value=[])
    manager = EpisodicMemoryContextManager(store=mock_store)
    return manager, mock_store


@pytest.mark.asyncio
async def test_log_action_success(
    episodic_manager: tuple[EpisodicMemoryContextManager, MagicMock],
) -> None:
    """Verifica que se registre una acción exitosamente y se persista el EpisodicEvent."""
    manager, mock_store = episodic_manager

    result = await manager.log_action(
        agent_role="threat_intel",
        action="scan_ports",
        inputs={"target": "192.168.1.50"},
        outputs={"open_ports": [80, 443]},
        result_status="success",
    )

    assert result is True
    mock_store.save_event.assert_called_once()
    saved_event = mock_store.save_event.call_args.args[0]
    assert isinstance(saved_event, EpisodicEvent)
    assert saved_event.agent_role == "threat_intel"
    assert saved_event.action == "scan_ports"


@pytest.mark.asyncio
async def test_log_action_store_failure(
    episodic_manager: tuple[EpisodicMemoryContextManager, MagicMock],
) -> None:
    """Verifica que log_action propague False si el store falla al guardar."""
    manager, mock_store = episodic_manager
    mock_store.save_event = AsyncMock(return_value=False)

    result = await manager.log_action(
        agent_role="threat_intel",
        action="scan_ports",
        inputs={"target": "192.168.1.50"},
        outputs={},
        result_status="error",
    )

    assert result is False
    mock_store.save_event.assert_called_once()


@pytest.mark.asyncio
async def test_get_recent_context(
    episodic_manager: tuple[EpisodicMemoryContextManager, MagicMock],
) -> None:
    """Verifica la recuperación de los eventos más recientes."""
    manager, mock_store = episodic_manager
    event = EpisodicEvent(
        agent_role="critic",
        action="review_critical",
        inputs={},
        outputs={},
        result_status="accept",
    )
    mock_store.query_events = AsyncMock(return_value=[event])

    context = await manager.get_recent_context(limit=5)

    assert len(context) == 1
    assert context[0].agent_role == "critic"
    mock_store.query_events.assert_called_once_with(limit=5)


@pytest.mark.asyncio
async def test_get_agent_history(
    episodic_manager: tuple[EpisodicMemoryContextManager, MagicMock],
) -> None:
    """Verifica la recuperación del historial de un agente específico."""
    manager, mock_store = episodic_manager
    event = EpisodicEvent(
        agent_role="coder",
        action="patch_proposal",
        inputs={},
        outputs={},
        result_status="success",
    )
    mock_store.query_events = AsyncMock(return_value=[event])

    history = await manager.get_agent_history(agent_role="coder", limit=10)

    assert len(history) == 1
    assert history[0].agent_role == "coder"
    mock_store.query_events.assert_called_once_with(agent_role="coder", limit=10)
