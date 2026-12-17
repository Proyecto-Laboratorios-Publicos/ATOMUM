"""API FastAPI para el servicio de contexto de ATOMUM."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any, Dict, Optional

from fastapi import APIRouter, FastAPI, HTTPException, Query

from atomum.context.service import ContextService

__all__ = ["app", "router", "context_svc"]

context_svc = ContextService()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    try:
        yield
    finally:
        await context_svc.aclose()


app = FastAPI(title="ATOMUM Context Service", lifespan=lifespan)
router = APIRouter()


def _parse_ttl(raw_ttl: Any) -> Optional[int]:
    if raw_ttl is None or isinstance(raw_ttl, bool):
        return None
    try:
        parsed = int(raw_ttl)
        return parsed if parsed > 0 else None
    except (OverflowError, TypeError, ValueError):
        return None


@router.get("/health")
async def health_check() -> Dict[str, Any]:
    return {
        "service": "context",
        "status": "ok",
        "redis_configured": bool(context_svc.redis_url and context_svc.redis_token),
        "namespace": context_svc.namespace,
    }


@router.get("/context/search")
async def search_context(
    q: str = Query(..., min_length=1, description="Texto a buscar en el contexto"),
    top_k: int = Query(5, ge=1, le=50, description="Máximo de coincidencias"),
) -> Dict[str, Any]:
    results = await context_svc.search(query=q, top_k=top_k)
    return {"query": q, "count": len(results), "results": results}


@router.get("/context/chain/{chain_key}/verify")
async def verify_context_chain(chain_key: str) -> Dict[str, Any]:
    clean_key = (chain_key or "").strip()
    if not clean_key:
        raise HTTPException(status_code=400, detail="La clave de cadena no puede estar vacía.")
    intact, verified_count = await context_svc.verify_chain(clean_key)
    return {
        "chain_key": clean_key,
        "intact": intact,
        "verified_records": verified_count,
    }


@router.get("/context/{key}")
async def get_context(key: str) -> Dict[str, Any]:
    clean_key = (key or "").strip()
    if not clean_key:
        raise HTTPException(status_code=400, detail="La clave de contexto no puede estar vacía.")
    val = await context_svc.get(clean_key)
    return {"key": clean_key, "value": val}


@router.post("/context/{key}")
async def set_context(key: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    clean_key = (key or "").strip()
    if not clean_key:
        raise HTTPException(status_code=400, detail="La clave de contexto no puede estar vacía.")
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="El cuerpo de la petición debe ser un objeto JSON.")

    ttl = _parse_ttl(payload.get("ttl"))
    await context_svc.set(clean_key, payload.get("value"), ttl)
    return {"status": "saved", "key": clean_key, "ttl": ttl}


app.include_router(router)
