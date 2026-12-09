"""TOTP (RFC 6238) second factor and single-use recovery codes for console login.

Standard 30-second, 6-digit, HMAC-SHA1 codes, as produced by Google Authenticator, 1Password, Authy and
similar apps. Implemented here (about 30 lines) rather than adding a dependency.

Replay: a code is accepted only for a time step later than the last one accepted for that user, so a
code seen over someone's shoulder can't be reused within its window.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from typing import List, Optional, Tuple
from urllib.parse import quote

STEP_SECONDS = 30
DIGITS = 6
WINDOW = 1  # accept one step either side, for clock drift
RECOVERY_CODE_COUNT = 10


def new_secret() -> str:
    """A 160-bit base32 secret (the RFC 4226 recommended length)."""
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def provisioning_uri(secret: str, account: str, issuer: str = "ARTO") -> str:
    """The otpauth:// URI an authenticator app imports (as a QR code or by pasting)."""
    label = quote(f"{issuer}:{account}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&digits={DIGITS}&period={STEP_SECONDS}"


def _key(secret: str) -> bytes:
    padded = secret.upper() + "=" * (-len(secret) % 8)
    return base64.b32decode(padded)


def code_at(secret: str, step: int) -> str:
    digest = hmac.new(_key(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10 ** DIGITS).zfill(DIGITS)


def current_step(now: Optional[float] = None) -> int:
    return int((time.time() if now is None else now) // STEP_SECONDS)


def verify(secret: str, code: str, last_step: int = -1, now: Optional[float] = None) -> Optional[int]:
    """The matched time step if `code` is valid and newer than `last_step`, else None."""
    code = (code or "").strip().replace(" ", "")
    if len(code) != DIGITS or not code.isdigit():
        return None
    step = current_step(now)
    for candidate in range(step - WINDOW, step + WINDOW + 1):
        if candidate > last_step and hmac.compare_digest(code_at(secret, candidate), code):
            return candidate
    return None


def _hash_recovery(code: str) -> str:
    # Recovery codes carry 50 bits of entropy each, so a fast hash is enough (no dictionary to attack).
    return hashlib.sha256(code.strip().lower().replace("-", "").encode()).hexdigest()


def new_recovery_codes() -> Tuple[List[str], List[str]]:
    """(codes to show the user once, hashes to store)."""
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
    codes = []
    for _ in range(RECOVERY_CODE_COUNT):
        raw = "".join(secrets.choice(alphabet) for _ in range(10))
        codes.append(f"{raw[:5]}-{raw[5:]}")
    return codes, [_hash_recovery(c) for c in codes]


def match_recovery(code: str, hashes: List[str]) -> Optional[str]:
    """The stored hash `code` matches (to remove it, since each code works once), else None."""
    digest = _hash_recovery(code or "")
    for stored in hashes:
        if hmac.compare_digest(stored, digest):
            return stored
    return None
