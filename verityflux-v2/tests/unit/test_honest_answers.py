"""An action that isn't built says so, and signing and tool tokens are for admins."""

import time

import jwt
import pytest
from fastapi.testclient import TestClient

SECRET = "honest-answers-test-secret-32-bytes-min"
KEY = "vf-honest-answers-admin-key"


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("VERITYFLUX_JWT_SECRET", SECRET)
    monkeypatch.setenv("VERITYFLUX_API_KEY", KEY)
    for name in ("VERITYFLUX_JWT_AUDIENCE", "VERITYFLUX_JWT_ISSUER"):
        monkeypatch.delenv(name, raising=False)
    from api.v2.main import app

    return TestClient(app, raise_server_exceptions=False)


def as_(role):
    token = jwt.encode({"sub": "u", "org_id": "default", "role": role, "exp": int(time.time()) + 600}, SECRET, algorithm="HS256")
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.parametrize("method,path,body", [
    ("POST", "/api/v1/vulnerabilities/sync", None),
    ("POST", "/api/v1/approvals/bulk/approve", {"request_ids": ["a"], "justification": "x"}),
    ("POST", "/api/v1/approvals/bulk/deny", {"request_ids": ["a"], "justification": "x"}),
    ("DELETE", "/api/v1/approvals/rules/r1", None),
    ("DELETE", "/api/v1/integrations/slack", None),
    ("POST", "/api/v1/integrations/slack/test", None),
])
def test_what_is_not_built_says_so(client, method, path, body):
    answer = client.request(method, path, json=body, headers=as_("admin"))
    assert answer.status_code == 501, answer.text
    assert "Nothing was changed" in answer.text
    assert client.request(method, path, json=body).status_code == 401


@pytest.mark.parametrize("path", ["/api/v2/mcp/issue-tool-token", "/api/v2/tools/sign", "/api/v2/aibom/register"])
def test_signing_and_tool_tokens_are_for_admins(client, path):
    body = {
        "/api/v2/mcp/issue-tool-token": {"agent_id": "a", "tool_name": "t", "session_id": "s"},
        "/api/v2/tools/sign": {"manifest": {"tool_name": "t"}},
        "/api/v2/aibom/register": {"component_id": "honest-test", "component_type": "tool", "version": "1", "provider": "p"},
    }[path]
    assert client.post(path, json=body, headers=as_("analyst")).status_code == 403
    # An admin, a service token and the suite's own key get past the role check.
    for headers in (as_("admin"), as_("api_user"), {"X-API-Key": KEY}):
        assert client.post(path, json=body, headers=headers).status_code not in (401, 403)
