"""Vestigia signer sidecar: holds the Ed25519 checkpoint key so the ledger process never does.

Run it as a separate process/container whose key file the ledger cannot read:

    VESTIGIA_SIGNER_KEY_PATH=/secrets/vestigia_signer.pem VESTIGIA_SIGNER_TOKEN=<token> \
        uvicorn signer_service:app --host 127.0.0.1 --port 8090

and point the ledger at it with VESTIGIA_SIGNER_URL=http://127.0.0.1:8090 (and the same VESTIGIA_SIGNER_TOKEN).
The service only signs checkpoint payloads; it never writes or reads the ledger. It records every (seq, hash)
it has signed (VESTIGIA_SIGNER_STATE_PATH) and refuses to sign the same seq with a different hash, so even a
writer holding the token cannot get a rewritten history signed.
"""

import base64
import json
import os
import secrets
import threading
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from core.signer import CHECKPOINT_VERSION, LocalEd25519Signer

app = FastAPI(title="Vestigia signer")
_signer = None
_state_lock = threading.Lock()


def _state_path() -> Path:
    return Path(os.getenv("VESTIGIA_SIGNER_STATE_PATH", "data/signer_state.json"))


def _load_state() -> dict:
    path = _state_path()
    return json.loads(path.read_text()) if path.exists() else {"segments": {}, "last_hash": None}


def _save_state(state: dict) -> None:
    path = _state_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state))
    os.replace(tmp, path)


def _get_signer() -> LocalEd25519Signer:
    global _signer
    if _signer is None:
        key_path = os.getenv("VESTIGIA_SIGNER_KEY_PATH")
        if not key_path:
            raise HTTPException(status_code=503, detail="VESTIGIA_SIGNER_KEY_PATH not configured")
        _signer = LocalEd25519Signer(key_path)
    return _signer


def _check_token(authorization: str) -> None:
    expected = os.getenv("VESTIGIA_SIGNER_TOKEN")
    if not expected:
        raise HTTPException(status_code=503, detail="VESTIGIA_SIGNER_TOKEN not configured")
    supplied = (authorization or "").removeprefix("Bearer ").strip()
    if not secrets.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="invalid signer token")


class SignRequest(BaseModel):
    payload: str  # base64 of the canonical checkpoint


@app.post("/sign")
def sign(req: SignRequest, authorization: str = Header(default="")):
    _check_token(authorization)
    try:
        raw = base64.b64decode(req.payload, validate=True)
        doc = json.loads(raw)
    except Exception:
        raise HTTPException(status_code=400, detail="payload must be a base64 checkpoint")
    # Sign only well-formed checkpoints, so the key can't be used as a general-purpose signing oracle.
    if not (isinstance(doc, dict) and set(doc) == {"v", "seg", "seq", "hash", "ts"}
            and doc["v"] == CHECKPOINT_VERSION and isinstance(doc["seq"], int) and doc["seq"] >= 1):
        raise HTTPException(status_code=400, detail="not a checkpoint payload")
    # Append-only, per ledger segment: a (segment, seq) once signed is never signed again with a different hash,
    # and a new segment is accepted only if it continues the chain (its genesis hash equals the last hash this
    # signer signed), which is what a rotation produces. Holding the token therefore lets a compromised writer sign
    # new entries, but not re-sign a rewritten history or start a fresh forged one.
    with _state_lock:
        state = _load_state()
        segments = state["segments"]
        seg, seq_key = doc["seg"], str(doc["seq"])
        if seg not in segments:
            if segments and seg != state.get("last_hash"):
                raise HTTPException(status_code=409, detail="unknown ledger segment does not continue the signed chain")
            segments[seg] = {}
        previous = segments[seg].get(seq_key)
        if previous is not None and previous != doc["hash"]:
            raise HTTPException(status_code=409,
                                detail=f"entry {doc['seq']} was already signed with a different hash")
        signature = base64.b64encode(_get_signer().sign(raw)).decode()
        if previous is None:
            segments[seg][seq_key] = doc["hash"]
            state["last_hash"] = doc["hash"]
            _save_state(state)
    return {"signature": signature}


@app.get("/public-key", response_class=PlainTextResponse)
def public_key(authorization: str = Header(default="")):
    _check_token(authorization)
    return _get_signer().public_key_pem().decode()
