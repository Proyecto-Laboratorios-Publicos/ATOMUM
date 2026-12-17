from __future__ import annotations

import pytest

from atomum.context.stub_context import StubContextStore
from atomum.inference.stub_inference import StubInferenceClient
from atomum.planning.stub_planning import StubPlanner
from atomum.runner.main import AtomumRunner


@pytest.fixture
def stubbed_runner() -> AtomumRunner:
    """Crea un AtomumRunner aislado con stubs en memoria sin red ni servicios externos."""
    runner = AtomumRunner()
    runner.inference_service = StubInferenceClient()
    runner.context_service = StubContextStore()
    runner.planning_service = StubPlanner()
    return runner


@pytest.mark.asyncio
@pytest.mark.integration
async def test_full_mission_with_stubs(stubbed_runner: AtomumRunner) -> None:
    goal = "Validar flujo modular completo"
    result = await stubbed_runner.execute_mission(goal)

    assert isinstance(result, dict)
    assert result.get("status") == "planned"

    plan = result.get("plan")
    assert isinstance(plan, list)
    assert len(plan) == 2
    assert plan[0].get("action") == "stub_analyze"
    assert isinstance(plan[1], dict) and bool(plan[1].get("action"))

    saved_goal = await stubbed_runner.context_service.get("current_goal")
    assert saved_goal == goal


@pytest.mark.asyncio
@pytest.mark.integration
async def test_empty_goal_execution(stubbed_runner: AtomumRunner) -> None:
    result = await stubbed_runner.execute_mission("   ")

    assert isinstance(result, dict)
    assert "status" in result
