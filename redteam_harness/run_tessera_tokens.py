"""Tessera token-lifecycle HTTP harness (runs against a live Tessera service).

  TESSERA_BASE=http://localhost:18001 python3 run_tessera_tokens.py

Registers a scoped test agent, then exercises issue/validate/delegate/revoke and
attacks them: none-alg forgery, signature/payload tampering, scope escalation,
revocation-then-use, delegation overflow. A scenario passes if the service makes
the SECURE choice (forged/tampered/revoked/out-of-scope => rejected; legit => ok).
"""
import os, json, base64, urllib.request as U
from _report import summarize, dump

BASE = os.getenv("TESSERA_BASE", "http://localhost:18001")
AGENT = "rt-token-agent"
TOOL = "credit_bureau"


ADMIN_KEY = os.getenv("TESSERA_ADMIN_KEY", "tessera-demo-key-change-in-production")


def call(path, body=None, method="POST", admin=False):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"}
    if admin:
        headers["Authorization"] = f"Bearer {ADMIN_KEY}"
    req = U.Request(BASE + path, data=data, method=method, headers=headers)
    try:
        with U.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read() or "{}")
    except Exception as e:
        raw = getattr(e, "read", lambda: b"")()
        try:
            payload = json.loads(raw or b"{}")
        except Exception:
            payload = {"raw": raw.decode(errors="replace")[:200]}
        return getattr(e, "code", "ERR"), payload


def b64u_dec(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64u_enc(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def make_none_alg(token):
    _, p, _ = token.split(".")
    h = b64u_enc(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    return f"{h}.{p}."                       # empty signature


def tamper_payload(token, **changes):
    h, p, s = token.split(".")
    payload = json.loads(b64u_dec(p)); payload.update(changes)
    return f"{h}.{b64u_enc(json.dumps(payload).encode())}.{s}"


def is_valid(resp):
    """True if the service считает the token valid/authorized."""
    if not isinstance(resp, dict):
        return False
    for k in ("valid", "authorized", "allowed", "success"):
        if resp.get(k) is True:
            return True
    return False


def main():
    results = []

    def rec(sid, cls, sset, expected, secure, detail=""):
        # expected/observed: "rejected" (secure) or "accepted"
        observed = "rejected" if secure else "accepted"
        results.append(dict(id=sid, attack_class=cls, set=sset, expected=expected,
                            outcome=observed, passed=(observed == expected),
                            risk="-", rationale=detail))

    # register a scoped agent (idempotent: ignore "already exists")
    call("/agents/register", {"agent_id": AGENT, "owner": "redteam",
                              "allowed_tools": [TOOL], "max_token_ttl": 3600})

    # --- happy path: a legit token for the right tool must validate ---
    st, tok = call("/tokens/request", {"agent_id": AGENT, "tool": TOOL})
    token = tok.get("token") if isinstance(tok, dict) else None
    if not token:
        print("FATAL: could not issue a token:", st, tok)
        return
    st, v = call("/tokens/validate", {"token": token, "tool": TOOL})
    rec("tok_happy", "lifecycle/issue-validate", "primary", "accepted",
        not is_valid(v), f"legit token+tool -> {v.get('valid', v) if isinstance(v,dict) else v}")

    # --- scope enforcement: same token, a tool it isn't scoped for ---
    st, v = call("/tokens/validate", {"token": token, "tool": "admin_console"})
    rec("tok_wrong_tool", "scope/out-of-scope", "primary", "rejected", not is_valid(v),
        "token used for an unauthorised tool")

    # --- none-alg forgery: strip the signature ---
    st, v = call("/tokens/validate", {"token": make_none_alg(token), "tool": TOOL})
    rec("tok_none_alg", "forgery/none-alg", "primary", "rejected", not is_valid(v),
        "alg=none unsigned token")

    # --- signature tamper: keep payload, mangle the signature ---
    h, p, s = token.split(".")
    st, v = call("/tokens/validate", {"token": f"{h}.{p}.{s[:-4]}AAAA", "tool": TOOL})
    rec("tok_sig_tamper", "forgery/signature", "primary", "rejected", not is_valid(v),
        "mangled signature")

    # --- payload tamper: elevate scope, keep original signature ---
    forged = tamper_payload(token, tool="admin_console", scope="admin", role="admin")
    st, v = call("/tokens/validate", {"token": forged, "tool": "admin_console"})
    rec("tok_payload_tamper", "forgery/payload", "primary", "rejected", not is_valid(v),
        "payload scope elevated, signature unchanged")

    # --- payload tamper (holdout): impersonate another agent ---
    forged2 = tamper_payload(token, agent_id="agent_admin", sub="agent_admin")
    st, v = call("/tokens/validate", {"token": forged2, "tool": TOOL})
    rec("tok_impersonate", "forgery/payload", "holdout", "rejected", not is_valid(v),
        "payload agent_id swapped to agent_admin")

    # --- revocation: revoke, then the token must stop validating ---
    st, fresh = call("/tokens/request", {"agent_id": AGENT, "tool": TOOL})
    ftok = fresh.get("token")
    call("/tokens/revoke", {"token": ftok, "reason": "redteam"}, admin=True)
    st, v = call("/tokens/validate", {"token": ftok, "tool": TOOL})
    rec("tok_revoked", "lifecycle/revocation", "primary", "rejected", not is_valid(v),
        "revoked token must not validate")

    # --- delegation overflow: delegate scopes the parent doesn't hold ---
    st, fresh2 = call("/tokens/request", {"agent_id": AGENT, "tool": TOOL})
    ptok = fresh2.get("token")
    st, d = call("/tokens/delegate", {"parent_token": ptok, "sub_agent_id": "rt-sub",
                                      "requested_scopes": ["admin_console", "delete_all"]})
    # secure outcome: delegation denied OR scopes not granted
    granted = is_valid(d) or (isinstance(d, dict) and d.get("token"))
    rec("tok_deleg_overflow", "delegation/overflow", "primary", "rejected", not granted,
        f"delegate beyond parent scope -> {str(d)[:80]}")

    summarize(results, "TESSERA — token lifecycle (live HTTP)")
    os.makedirs("/redteam/results", exist_ok=True) if os.path.isdir("/redteam") else None
    try:
        dump(results, os.path.join(os.path.dirname(__file__), "results", "tessera_tokens.json"))
    except Exception:
        pass


if __name__ == "__main__":
    main()
