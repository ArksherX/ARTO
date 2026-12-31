#!/usr/bin/env python3
"""Checks a running suite through its console, as a browser would: nothing without a sign-in, everything with one,
and only an admin can change things. Works for Docker and for ./launch_suite.sh. Needs nothing but Python.

    python tests/console_sign_in_check.py [http://127.0.0.1:5173]

It leaves two disabled accounts and one stopped sample agent behind."""
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5173").rstrip("/")
READ = ("tessera/agents/list", "vestigia/events", "verityflux/api/v1/soc/agents", "verityflux/api/v1/soc/metrics")
failed = 0


def call(path, body=None, token="", method=None, headers=None):
    headers = {"Content-Type": "application/json", **(headers or {}), **({"Authorization": f"Bearer {token}"} if token else {})}
    req = urllib.request.Request(f"{BASE}/{path}", None if body is None else json.dumps(body).encode(), headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
    except OSError as e:
        return 0, str(e)


def check(name, ok, got=""):
    global failed
    failed += not ok
    print(("ok    " if ok else "FAIL  ") + name + ("" if ok else f"  got: {str(got)[:200]}"))


def suite_key(name):
    """From the shell or .env, as the suite itself does. Never printed."""
    env = ROOT / ".env"
    saved = dict(line.split("=", 1) for line in env.read_text().splitlines() if "=" in line and not line.startswith("#")) if env.exists() else {}
    return os.environ.get(name) or saved.get(name, "").strip().strip("'\"")


def users(*args, answers=""):
    # In its own session there is no terminal, so the password is read from standard input.
    return subprocess.run(["setsid", "-w", "./scripts/users.sh", *args], cwd=ROOT, input=answers, text=True, capture_output=True, timeout=90)


for _ in range(60):
    if call("")[0] == 200 and all(call(f"api/{s}/health")[0] == 200 for s in ("tessera", "vestigia", "verityflux")):
        break
    time.sleep(2)
status, page = call("")
check("the console is served", status == 200 and '<div id="root">' in page, status)
for path in READ:
    status, _ = call("api/" + path)
    check(f"no sign-in, nothing to see: {path}", status == 401, status)

token, emails, renew = {}, {}, {}
for role in ("admin", "analyst"):
    emails[role], password = f"{role}-{uuid.uuid4().hex[:8]}@example.com", uuid.uuid4().hex
    done = users("add", "--role", role, "--email", emails[role], answers=f"{password}\n{password}\n")
    check(f"an {role} can be added", done.returncode == 0, done.stdout + done.stderr)
    status, _ = call("api/verityflux/api/v1/auth/login", {"email": emails[role], "password": "not-the-password"})
    check("a wrong password is refused", status == 401, status)
    status, body = call("api/verityflux/api/v1/auth/login", {"email": emails[role], "password": password})
    check(f"the {role} can sign in", status == 200, body)
    if status != 200:
        sys.exit(1)
    token[role], renew[role] = json.loads(body)["access_token"], json.loads(body)["refresh_token"]
    for path in READ:
        status, body = call("api/" + path, token=token[role])
        check(f"the {role} sees {path}", status == 200, body)

agent = {"agent_id": f"sign-in-check-{uuid.uuid4().hex[:8]}", "owner": "check", "allowed_tools": ["read_file"]}
status, body = call("api/tessera/agents/register", agent, token["analyst"])
check("an analyst cannot register an agent", status == 403, body)
entry = {"actor_id": "sign-in-check", "action_type": "CHECK", "status": "SUCCESS", "evidence": {"summary": "sign-in check"}}
status, body = call("api/vestigia/events", entry, token["analyst"])
check("an analyst cannot add to the record", status == 403, body)
status, body = call("api/vestigia/events", entry, token["admin"])
check("an admin can add to it", status in (200, 201), body)
status, body = call("api/tessera/agents/register", agent, token["admin"])
check("an admin can register one", status == 200, body)
status, body = call(f"api/tessera/agents/{agent['agent_id']}", token=token["admin"], method="DELETE")
check("and can remove it", status == 200, body)

# What the suite's own key files is what people see. An empty page answers 200 too.
key = {"X-API-Key": suite_key("VERITYFLUX_API_KEY")}
name = f"seen-{uuid.uuid4().hex[:8]}"
status, body = call("api/verityflux/api/v1/soc/agents", {"name": name, "agent_type": "check"}, headers=key)
check("the suite can file an agent", status == 200, body)
filed = json.loads(body)["id"] if status == 200 else "none"
status, body = call("api/verityflux/api/v1/approvals", {"agent_id": filed, "agent_name": name, "tool_name": "read_file", "action_type": "check", "risk_score": 50}, headers=key)
check("and ask for an approval", status == 200, body)
for role in emails:
    status, body = call("api/verityflux/api/v1/soc/agents?limit=200", token=token[role])
    check(f"the {role} sees that agent", name in body, body)
    status, body = call("api/verityflux/api/v1/approvals/pending", token=token[role])
    check(f"the {role} sees that request", name in body, body)
asked = next((a["id"] for a in json.loads(body) if name in a["title"]), "none") if status == 200 else "none"
status, body = call(f"api/verityflux/api/v1/approvals/{asked}/decide", {"decision": "deny", "justification": "check"}, token["admin"])
check("an admin can decide it", status == 200, body)
status, body = call(f"api/verityflux/api/v1/soc/agents/{filed}/quarantine", {"reason": "check"}, token["admin"])
check("an admin can stop that agent", status == 200, body)
status, body = call("api/verityflux/api/v2/intercept/tool-call", {"agent_id": filed, "tool_name": "read_file", "arguments": {}}, headers=key)
check("and its calls are refused", '"block"' in body and "quarantined" in body, body)

check("a renewal token is not a sign-in", all(call("api/" + p, token=renew["admin"])[0] in (401, 403) for p in READ))
status, body = call("api/verityflux/api/v1/auth/refresh", {"refresh_token": renew["admin"]})
check("a sign-in can be renewed", status == 200, body)
for role in emails:
    users("disable", "--email", emails[role])
status, _ = call("api/verityflux/api/v1/auth/refresh", {"refresh_token": renew["admin"]})
check("but not after the account is disabled", status == 401, status)
sys.exit(1 if failed else 0)
