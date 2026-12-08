"""Ed25519 checkpoint signing for the Vestigia ledger.

Why: the hash chain (plain SHA-256, or HMAC with VESTIGIA_SECRET_SALT) can be recomputed by whoever can write
the ledger. A compromised writer can therefore rewrite history and produce a chain that verifies. Signed
checkpoints close that gap when the signing key is held by a separate process:

- The ledger asks a signer to sign {seq, hash, ts} after appending. Checkpoints go to <ledger>.checkpoints.jsonl.
- RemoteSigner (VESTIGIA_SIGNER_URL) keeps the private key in another process (see vestigia/signer_service.py),
  so the ledger process never holds it. LocalEd25519Signer (VESTIGIA_SIGNER_KEY_PATH) is for development: it
  gives signatures but no isolation from the writer.
- Anyone verifies with the public key alone (validator.py --pubkey), with no shared secret.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
from typing import Dict, List, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

CHECKPOINT_VERSION = 1


def canonical_checkpoint(segment: str, seq: int, entry_hash: str, timestamp: str) -> bytes:
    """segment = integrity_hash of the ledger file's first (genesis) entry. After a rotation the new genesis
    hash equals the previous ledger's last hash, so segments chain."""
    return json.dumps({"v": CHECKPOINT_VERSION, "seg": str(segment), "seq": int(seq), "hash": str(entry_hash),
                       "ts": str(timestamp)}, sort_keys=True, separators=(",", ":")).encode()


def key_id(public_key_pem: bytes) -> str:
    return hashlib.sha256(public_key_pem).hexdigest()[:16]


def load_public_key(pem: bytes) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(pem)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("public key is not Ed25519")
    return key


class LocalEd25519Signer:
    """Holds the private key in this process. Development only: no isolation from the ledger writer."""

    isolated = False

    def __init__(self, key_path: str):
        path = Path(key_path)
        if path.exists():
            key = serialization.load_pem_private_key(path.read_bytes(), password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise ValueError("signing key is not Ed25519")
        else:
            key = Ed25519PrivateKey.generate()
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
            os.chmod(path, 0o600)
        self._key = key

    def public_key_pem(self) -> bytes:
        return self._key.public_key().public_bytes(serialization.Encoding.PEM,
                                                   serialization.PublicFormat.SubjectPublicKeyInfo)

    def sign(self, payload: bytes) -> bytes:
        return self._key.sign(payload)


class RemoteSigner:
    """Asks a separate signer service to sign, so the private key never enters the ledger process."""

    isolated = True

    def __init__(self, url: str, token: Optional[str] = None, timeout: float = 5.0):
        self.url = url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self._public_pem: Optional[bytes] = None

    def _headers(self) -> Dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"} if self.token else {}

    def public_key_pem(self) -> bytes:
        if self._public_pem is None:
            import httpx
            r = httpx.get(f"{self.url}/public-key", headers=self._headers(), timeout=self.timeout)
            r.raise_for_status()
            self._public_pem = r.text.encode()
        return self._public_pem

    def sign(self, payload: bytes) -> bytes:
        import httpx
        r = httpx.post(f"{self.url}/sign", json={"payload": base64.b64encode(payload).decode()},
                       headers=self._headers(), timeout=self.timeout)
        r.raise_for_status()
        return base64.b64decode(r.json()["signature"])


def build_signer_from_env():
    url = os.getenv("VESTIGIA_SIGNER_URL")
    if url:
        return RemoteSigner(url, os.getenv("VESTIGIA_SIGNER_TOKEN"))
    key_path = os.getenv("VESTIGIA_SIGNER_KEY_PATH")
    if key_path:
        return LocalEd25519Signer(key_path)
    return None


def make_checkpoint(signer, segment: str, seq: int, entry_hash: str, timestamp: str) -> Dict:
    payload = canonical_checkpoint(segment, seq, entry_hash, timestamp)
    return {
        "payload": json.loads(payload),
        "signature": base64.b64encode(signer.sign(payload)).decode(),
        "key_id": key_id(signer.public_key_pem()),
        "isolated_signer": bool(getattr(signer, "isolated", False)),
    }


def verify_checkpoints(entries: List[Dict], checkpoints: List[Dict], public_key_pem: bytes) -> List[Dict]:
    """Issues found when checking signed checkpoints against ledger entries (empty list = all good).

    Each issue: {"severity": "critical"|"warning", "type": str, "description": str, "seq": int|None}.
    """
    issues: List[Dict] = []
    pub = load_public_key(public_key_pem)
    expected_kid = key_id(public_key_pem)
    if not checkpoints:
        return [{"severity": "critical", "type": "NO_CHECKPOINTS",
                 "description": "no signed checkpoints to verify", "seq": None}]
    covered = 0
    segment = entries[0].get("integrity_hash") if entries else None
    for cp in checkpoints:
        payload = cp.get("payload") or {}
        seq = payload.get("seq")
        if payload.get("seg") != segment:
            issues.append({"severity": "critical", "type": "CHECKPOINT_WRONG_SEGMENT",
                           "description": "checkpoint belongs to a different ledger segment (genesis changed?)",
                           "seq": seq})
            continue
        if cp.get("key_id") != expected_kid:
            issues.append({"severity": "critical", "type": "CHECKPOINT_WRONG_KEY",
                           "description": f"checkpoint signed by key {cp.get('key_id')}, expected {expected_kid}",
                           "seq": seq})
            continue
        try:
            pub.verify(base64.b64decode(cp.get("signature", "")),
                       canonical_checkpoint(payload.get("seg"), seq, payload.get("hash"), payload.get("ts")))
        except (InvalidSignature, ValueError, TypeError):
            issues.append({"severity": "critical", "type": "CHECKPOINT_BAD_SIGNATURE",
                           "description": "checkpoint signature does not verify", "seq": seq})
            continue
        if not isinstance(seq, int) or seq < 1 or seq > len(entries):
            issues.append({"severity": "critical", "type": "CHECKPOINT_BEYOND_LEDGER",
                           "description": f"signed checkpoint for entry {seq} but the ledger has {len(entries)} "
                                          "entries (truncated?)", "seq": seq})
            continue
        if entries[seq - 1].get("integrity_hash") != payload.get("hash"):
            issues.append({"severity": "critical", "type": "CHECKPOINT_HASH_MISMATCH",
                           "description": f"entry {seq} no longer matches its signed checkpoint (rewritten?)",
                           "seq": seq})
            continue
        covered = max(covered, seq)
    if covered < len(entries):
        issues.append({"severity": "warning", "type": "UNSIGNED_TAIL",
                       "description": f"entries {covered + 1}..{len(entries)} are not covered by a signed checkpoint",
                       "seq": covered + 1})
    return issues


def load_checkpoints(path: Path) -> List[Dict]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text().splitlines():
        line = line.strip()
        if line:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                out.append({"payload": {}, "signature": "", "key_id": "corrupt-line"})
    return out
