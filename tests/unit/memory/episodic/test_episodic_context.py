from __future__ import annotations
from datetime import datetime
from unittest.mock import MagicMock, AsyncMock
from memory.episodic.context_manager import EpisodicMemoryContextManager
from memory.episodic.store import EpisodicMemoryStore
from memory.episodic.models import EpisodicEvent
import pytest

@pytest.mark.asyncio
async def test_log_action_success():
    """Verifica que se registre una acción exitosamente."""
    mock_store = MagicMock(spec=EpisodicMemoryStore)
    mock_store.save_event = AsyncMock(return_value=True)
    manager = EpisodicMemoryContextManager(store=mock_store)
    
    result = await manager.log_action(
        agent_role="threat_intel",
        action="scan_ports",
        inputs={"target": "192.168.1.50"},
        outputs={"open_ports": [80, 443]},
        result_status="success"
    )
    
    assert result is True
    # Verificamos que se haya llamado a save_event
    mock_store.save_event.assert_called_once()

@pytest.mark.asyncio
async def test_get_recent_context():
    """Verifica la recuperación de los eventos más recientes."""
    mock_store = MagicMock(spec=EpisodicMemoryStore)
    event = EpisodicEvent(
        agent_role="critic",
        action="review_critical",
        inputs={},
        outputs={},
        result_status="accept"
    )
    mock_store.query_events = AsyncMock(return_value=[event])
    manager = EpisodicMemoryContextManager(store=mock_store)
    
    context = await manager.get_recent_context(limit=5)
    
    assert len(context) == 1
    assert context[0].agent_role == "critic"
    mock_store.query_events.assert_called_once_with(limit=5)

@pytest.mark.asyncio
async def test_get_agent_history():
    """Verifica la recuperación del historial de un agente específico."""
    mock_store = MagicMock(spec=EpisodicMemoryStore)
    event = EpisodicEvent(
        agent_role="coder",
        action="patch_proposal",
        inputs={},
        outputs={},
        result_status="success"
    )
    mock_store.query_events = AsyncMock(return_value=[event])
    manager = EpisodicMemoryContextManager(store=mock_store)
    
    history = await manager.get_agent_history(agent_role="coder", limit=10)
    
    assert len(history) == 1
    assert history[0].agent_role == "coder"
    mock_store.query_events.assert_called_once_with(agent_role="coder", limit=10)
