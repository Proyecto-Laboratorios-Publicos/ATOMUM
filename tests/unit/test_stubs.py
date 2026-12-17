from __future__ import annotations

import pytest

from atomum.context.stub_context import StubContextStore
from atomum.inference.stub_inference import StubInferenceClient
from atomum.planning.stub_planning import StubPlanner


@pytest.fixture
def stub_inference_client() -> StubInferenceClient:
    """Provee un cliente de inferencia stub aislado."""
    return StubInferenceClient()


@pytest.fixture
def stub_context_store() -> StubContextStore:
    """Provee un almacén de contexto stub en memoria."""
    return StubContextStore()


@pytest.fixture
def stub_planner() -> StubPlanner:
    """Provee un planificador stub aislado."""
    return StubPlanner()


@pytest.mark.asyncio
async def test_stub_inference(stub_inference_client: StubInferenceClient) -> None:
    res = await stub_inference_client.run(
        "llama3-70b-8192",
        {"messages": [{"role": "user", "content": "Hola Atomum"}]},
    )

    assert isinstance(res, dict)
    assert res.get("status") == "success"
    assert isinstance(res.get("content"), str)
    assert "Hola Atomum" in res["content"]


@pytest.mark.asyncio
async def test_stub_context(stub_context_store: StubContextStore) -> None:
    assert await stub_context_store.get("clave_inexistente") is None

    await stub_context_store.set("objetivo", "Refactorizar arquitectura")
    val = await stub_context_store.get("objetivo")

    assert val == "Refactorizar arquitectura"


@pytest.mark.asyncio
async def test_stub_planner(stub_planner: StubPlanner) -> None:
    plan = await stub_planner.create_plan("Optimizar agente", {})

    assert isinstance(plan, list)
    assert len(plan) == 2
    assert isinstance(plan[0], dict)
    assert plan[0].get("action") == "stub_analyze"
    assert isinstance(plan[1], dict) and bool(plan[1].get("action"))
