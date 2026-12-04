"""
Wiring escalation_contract to Tessera's real RevocationList -- the concrete
"consequence" half of the design.

This module is the only place in this package that imports Tessera. It
exists so the core contract.py stays dependency-free and independently
testable, while this adapter proves the design actually connects to
working enforcement: Tessera's Gatekeeper.validate_access() already checks
RevocationList.is_revoked(jti) on every request (gatekeeper.py:79), so a
revocation triggered here is real and immediate, not a new code path that
still needs its own separate enforcement wiring.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Optional

from .contract import EscalationContract, EscalationContractStore


def make_tessera_revoking_store(
    revocation_list,  # tessera.revocation.RevocationList -- typed loosely so
                       # this module doesn't hard-import tessera at module
                       # load time; see revoking_on_expire() below.
    ttl_seconds: Optional[int] = None,
) -> EscalationContractStore:
    """
    Build an EscalationContractStore whose on_expire callback revokes the
    contract's subject_token (the token's jti) via a real Tessera
    RevocationList.

    Args:
        revocation_list: a tessera.revocation.RevocationList instance (or
            anything exposing the same .revoke(jti, reason=..., ttl=...)
            method -- duck-typed deliberately, so a test double works
            without needing Tessera installed).
        ttl_seconds: forwarded to RevocationList.revoke()'s ttl parameter;
            None uses RevocationList's own default (7 days).

    Returns:
        EscalationContractStore configured to revoke on expiry. A contract
        opened without a subject_token is expired without any revocation
        call -- there's nothing to revoke, and that's a legitimate use
        (a finding that needs human attention but doesn't gate a specific
        credential).
    """

    def revoking_on_expire(contract: EscalationContract) -> None:
        if not contract.subject_token:
            return
        revocation_list.revoke(
            contract.subject_token,
            reason=f"unacknowledged escalation contract expired: {contract.reason}",
            ttl=ttl_seconds,
        )

    return EscalationContractStore(on_expire=revoking_on_expire)


class TesseraHttpRevocationList:
    """RevocationList over Tessera's HTTP API, for a process that is not Tessera.

    Same .revoke(jti, reason=..., ttl=...) shape as tessera.revocation.RevocationList,
    so it plugs into make_tessera_revoking_store() or TenantEscalationManager.
    Always authenticates with the admin bearer key; raises on any non-2xx so a
    failed revocation is never mistaken for a successful one.
    """

    def __init__(self, base_url: str, admin_key: str, timeout: float = 10.0):
        base_url = (base_url or "").rstrip("/")
        if not base_url.startswith(("http://", "https://")):
            raise ValueError("Tessera base_url must be an http(s) URL")
        if not admin_key:
            raise ValueError("Tessera admin key is required to revoke")
        self._url = f"{base_url}/tokens/revoke"
        self._key = admin_key
        self._timeout = timeout

    def revoke(self, jti: str, reason: str = "escalation contract expired", ttl: Optional[int] = None) -> None:
        body = json.dumps({"jti": jti, "reason": reason}).encode()
        req = urllib.request.Request(
            self._url, data=body, method="POST",
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {self._key}"},
        )
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                if not 200 <= resp.status < 300:
                    raise RuntimeError(f"Tessera revoke returned HTTP {resp.status}")
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"Tessera revoke returned HTTP {exc.code}") from None


__all__ = ["make_tessera_revoking_store", "TesseraHttpRevocationList"]
