"""
Credential store for /api/v1/auth/login.

Users live in one global document ("users.json") on the shared doc_store, so
they persist in PostgreSQL when VERITYFLUX_DB_DSN is set and in a JSON file
otherwise. Only bcrypt hashes are stored.

Provisioning:
  - python manage_users.py add|list|disable   (prompts for the password)
  - or, on an empty store, a bootstrap admin from
      VERITYFLUX_BOOTSTRAP_ADMIN_EMAIL
      VERITYFLUX_BOOTSTRAP_ADMIN_PASSWORD_HASH   (bcrypt hash, never plaintext)
      VERITYFLUX_BOOTSTRAP_ADMIN_ORG              (default "default")
"""

import logging
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import bcrypt

logger = logging.getLogger("verityflux.user_store")

DOC_NAME = "users.json"
ROLES = ("admin", "analyst")
MIN_PASSWORD_LENGTH = 12
_BCRYPT_ROUNDS = 12

_dummy_hash: Optional[bytes] = None


def user_store_path() -> Path:
    env_path = os.getenv("VERITYFLUX_USER_STORE_PATH")
    if env_path:
        return Path(env_path)
    return Path(__file__).resolve().parents[1] / "data" / DOC_NAME


def _normalize_email(email: str) -> str:
    return (email or "").strip().lower()


def _load(store) -> Dict[str, Dict[str, Any]]:
    doc = store.read(None, DOC_NAME) or {}
    return dict(doc.get("users", {}))


def _save(store, users: Dict[str, Dict[str, Any]]) -> None:
    store.write(None, DOC_NAME, {"users": users})


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=_BCRYPT_ROUNDS)).decode()


def _check(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode(), password_hash.encode())
    except (ValueError, TypeError):
        return False


def _burn_time(password: str) -> None:
    """Spend one bcrypt check so unknown emails take as long as wrong passwords."""
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = bcrypt.hashpw(b"unused", bcrypt.gensalt(rounds=_BCRYPT_ROUNDS))
    bcrypt.checkpw((password or "").encode(), _dummy_hash)


def add_user(store, email: str, password: str, organization_id: str,
             role: str = "analyst") -> Dict[str, Any]:
    email = _normalize_email(email)
    if not email or "@" not in email:
        raise ValueError("a valid email is required")
    if role not in ROLES:
        raise ValueError(f"role must be one of {ROLES}")
    if not organization_id or not organization_id.strip():
        raise ValueError("organization_id is required")
    if len(password or "") < MIN_PASSWORD_LENGTH:
        raise ValueError(f"password must be at least {MIN_PASSWORD_LENGTH} characters")
    users = _load(store)
    if email in users:
        raise ValueError(f"user {email} already exists")
    users[email] = {
        "user_id": f"user-{uuid.uuid4().hex[:12]}",
        "email": email,
        "organization_id": organization_id.strip(),
        "role": role,
        "password_hash": hash_password(password),
        "disabled": False,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    _save(store, users)
    return _public(users[email])


def set_disabled(store, email: str, disabled: bool = True) -> None:
    email = _normalize_email(email)
    users = _load(store)
    if email not in users:
        raise ValueError(f"user {email} not found")
    users[email]["disabled"] = disabled
    _save(store, users)


def list_users(store) -> List[Dict[str, Any]]:
    return [_public(u) for u in _load(store).values()]


def _public(user: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in user.items() if k != "password_hash"}


def ensure_bootstrap_admin(store) -> None:
    """Seed one admin from env, only while the store is empty."""
    email = _normalize_email(os.getenv("VERITYFLUX_BOOTSTRAP_ADMIN_EMAIL", ""))
    password_hash = os.getenv("VERITYFLUX_BOOTSTRAP_ADMIN_PASSWORD_HASH", "").strip()
    if not (email and password_hash):
        return
    users = _load(store)
    if users:
        return
    if not password_hash.startswith(("$2a$", "$2b$", "$2y$")):
        logger.error("VERITYFLUX_BOOTSTRAP_ADMIN_PASSWORD_HASH is not a bcrypt hash; not seeding")
        return
    users[email] = {
        "user_id": f"user-{uuid.uuid4().hex[:12]}",
        "email": email,
        "organization_id": os.getenv("VERITYFLUX_BOOTSTRAP_ADMIN_ORG", "default").strip() or "default",
        "role": "admin",
        "password_hash": password_hash,
        "disabled": False,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    _save(store, users)
    logger.info("Seeded bootstrap admin %s", email)


def verify_credentials(store, email: str, password: str) -> Optional[Dict[str, Any]]:
    """The user's public record on success, else None. Never says which part failed."""
    ensure_bootstrap_admin(store)
    users = _load(store)
    if not users:
        logger.warning("Login attempted but no users are provisioned (see manage_users.py)")
    user = users.get(_normalize_email(email))
    if user is None:
        _burn_time(password)
        return None
    if not _check(password or "", user.get("password_hash", "")):
        return None
    if user.get("disabled"):
        return None
    return _public(user)
