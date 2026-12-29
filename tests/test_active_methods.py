import json

import pytest

from argo.contracts import Actions, CredentialRef, Engagement, Scope
from argo.network import HTTPBroker
from argo.scope import ScopeError, authorize, normalize

ORIGIN = "https://api.pass.ragusa.dev:443"

def make(**scope_kw):
    kw = {"http_methods": ["GET", "POST"]}
    kw.update(scope_kw)
    scope = Scope(web_origins=[ORIGIN], **kw)
    return Engagement(id="ragusapass-active-test", purpose="test", scope=scope,
                      actions=Actions(local_audit=False, web_observe=True, web_validate=True))

def with_cred(eng):
    eng.credential_refs.append(CredentialRef(name="citizen-test", hush_ref="RAGUSAPASS_TEST_CITIZEN", origin=ORIGIN, role="citizen-test"))
    return eng

def test_delete_never_supported():
    with pytest.raises(ScopeError, match="DELETE"):
        normalize(make(http_methods=["GET", "DELETE"], active_non_destructive=True))

def test_write_requires_flag_and_credential():
    with pytest.raises(ScopeError, match="active_non_destructive"):
        normalize(with_cred(make()))
    with pytest.raises(ScopeError, match="credential_ref"):
        normalize(make(active_non_destructive=True))

def test_write_engagement_normalizes_with_flag_and_credential():
    normalized = normalize(with_cred(make(active_non_destructive=True)))
    assert normalized.scope.http_methods == ["GET", "POST"]

def test_broker_rejects_write_without_body_or_idempotency():
    broker = HTTPBroker(authorize(with_cred(make(active_non_destructive=True)), "test", "test-ref", 1))
    with pytest.raises(ScopeError, match="JSON body and an Idempotency-Key"):
        broker.request(ORIGIN + "/pass-requests", "POST")
    with pytest.raises(ScopeError, match="valid JSON"):
        broker.request(ORIGIN + "/pass-requests", "POST", body="not-json", idempotency_key="test-key-123")
    with pytest.raises(ScopeError, match="destructive-looking"):
        broker.request(ORIGIN + "/pass-requests/delete", "POST", body=json.dumps({"x": 1}), idempotency_key="test-key-123")

def test_web_tool_schema_includes_write_methods():
    from argo.agent import web_tool_schemas
    schemas = web_tool_schemas(normalize(with_cred(make(active_non_destructive=True))))
    assert schemas["web.request"]["properties"]["method"]["enum"] == ["GET", "POST"]
    assert "body" in schemas["web.request"]["properties"]
