import time
import uuid
from contextlib import asynccontextmanager
from typing import Dict, Any, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from app.engine import DPDPShield

VAULT_TTL_SECONDS = 300


class TextRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=20000)
    session_id: Optional[str] = None
    keep_vault: bool = True


class RestoreRequest(BaseModel):
    session_id: str = Field(..., min_length=1)
    llm_response: str = Field(..., min_length=0)


def _prune_expired_vaults(vaults: Dict[str, Dict[str, Any]]) -> None:
    now = time.monotonic()
    expired = [k for k, v in vaults.items() if now - v["created_at"] > VAULT_TTL_SECONDS]
    for k in expired:
        del vaults[k]


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.shield = DPDPShield()
    app.state.vaults = {}
    try:
        yield
    finally:
        app.state.vaults.clear()


app = FastAPI(title="DPDP Shield API", version="0.1.0", lifespan=lifespan)


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok"}


@app.post("/scan")
def scan_text(req: TextRequest) -> Dict[str, Any]:
    result = app.state.shield.scan_and_redact(req.text)
    return {
        "entity_count": result["entity_count"],
        "latency_ms": result["latency_ms"],
        "findings": [
            {
                "entity_type": f["entity_type"],
                "token": f["token"],
                "start": f["start"],
                "end": f["end"],
                "rule": f["rule"],
                "confidence": f["confidence"],
            }
            for f in result["findings"]
        ],
    }


@app.post("/redact")
def redact_text(req: TextRequest) -> Dict[str, Any]:
    _prune_expired_vaults(app.state.vaults)
    result = app.state.shield.scan_and_redact(req.text)

    session_id: Optional[str] = None
    if req.keep_vault and result["vault"]:
        session_id = req.session_id or str(uuid.uuid4())
        app.state.vaults[session_id] = {
            "created_at": time.monotonic(),
            "vault": result["vault"],
        }

    return {
        "session_id": session_id,
        "sanitized_text": result["sanitized_text"],
        "entity_count": result["entity_count"],
        "latency_ms": result["latency_ms"],
        "findings": result["findings"],
    }


@app.post("/restore")
def restore_text(req: RestoreRequest) -> Dict[str, Any]:
    _prune_expired_vaults(app.state.vaults)
    entry = app.state.vaults.get(req.session_id)
    if not entry:
        raise HTTPException(status_code=404, detail="Session vault not found or expired")

    restored = app.state.shield.restore(req.llm_response, vault=entry["vault"])
    return {"session_id": req.session_id, "restored_text": restored}