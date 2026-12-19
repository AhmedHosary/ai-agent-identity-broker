import json
import time

import jwt
import pytest

import demo
from broker.aws import session_policy


@pytest.fixture
def env():
    return demo.build()


def test_all_demo_scenarios_behave_as_expected():
    rows, broker, tclient = demo.scenarios()
    failed = [r for r in rows if not r[3]]
    assert not failed, failed
    events = [e["event"] for e in broker.events]
    assert {"token_issued", "token_denied", "approval_requested", "approval_approved", "agent_suspended"} <= set(events)


def test_token_names_user_and_agent_and_is_short_lived(env):
    idp, broker, _, _, agents = env
    r = agents["support-assistant"].request_token(idp.token("alice"), ["tickets.read"], "t")
    claims = jwt.decode(r.json()["access_token"], options={"verify_signature": False})
    assert claims["sub"] == "alice" and claims["act"] == {"sub": "support-assistant"}
    assert claims["exp"] - claims["iat"] <= 300
    assert claims["scope"] == "tickets.read"
    assert "jkt" in claims["cnf"]


def test_scope_is_intersection_of_agent_and_user(env):
    idp, _, _, _, agents = env
    r = agents["ops-agent"].request_token(idp.token("alice"), ["tickets.read", "repo.delete"], "t")
    assert r.status_code == 403
    assert r.json()["denied"] == ["repo.delete"]


def test_expired_user_token_rejected(env):
    idp, _, _, _, agents = env
    r = agents["support-assistant"].request_token(idp.token("alice", ttl=-10), ["tickets.read"], "t")
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"


def test_token_from_unknown_issuer_rejected(env):
    _, _, _, _, agents = env
    from broker.demo_idp import DemoIdP
    other = DemoIdP()  # same issuer name, different key
    r = agents["support-assistant"].request_token(other.token("alice"), ["tickets.read"], "t")
    assert r.status_code == 400


def test_dpop_required_at_token_endpoint(env):
    idp, _, bclient, _, agents = env
    a = agents["support-assistant"]
    r = bclient.post("/token", data={"grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                                     "subject_token": idp.token("alice"), "actor_token": a.assertion(),
                                     "scope": "tickets.read", "task": "t"})
    assert r.status_code == 400 and r.json()["error"] == "invalid_dpop_proof"


def test_actor_assertion_cannot_be_replayed(env):
    idp, _, bclient, _, agents = env
    a = agents["support-assistant"]
    assertion = a.assertion()
    a.assertion = lambda: assertion
    assert a.request_token(idp.token("alice"), ["tickets.read"], "t").status_code == 200
    r = a.request_token(idp.token("alice"), ["tickets.read"], "t")
    assert r.status_code == 400 and "replayed" in r.json()["error_description"]


def test_approval_cannot_be_reused_for_other_scopes(env):
    idp, _, bclient, _, agents = env
    ops, bob = agents["ops-agent"], idp.token("bob")
    ap = ops.request_token(bob, ["db.rotate_password"], "t").json()["approval_id"]
    bclient.post(f"/approvals/{ap}", json={"approve": True}, headers={"Authorization": f"Bearer {bob}"})
    r = ops.request_token(bob, ["repo.delete"], "t", approval_id=ap)
    assert r.status_code == 400


def test_denied_approval_gives_no_token(env):
    idp, _, bclient, _, agents = env
    ops, bob = agents["ops-agent"], idp.token("bob")
    ap = ops.request_token(bob, ["repo.delete"], "t").json()["approval_id"]
    bclient.post(f"/approvals/{ap}", json={"approve": False}, headers={"Authorization": f"Bearer {bob}"})
    assert ops.request_token(bob, ["repo.delete"], "t", approval_id=ap).status_code == 403


def test_tool_rejects_token_signed_by_someone_else(env):
    _, _, _, tclient, agents = env
    from broker.crypto import new_key
    forged = jwt.encode({"iss": "https://broker.example", "sub": "alice", "aud": "tool-server",
                         "act": {"sub": "support-assistant"}, "scope": "repo.delete", "task": "x",
                         "exp": int(time.time()) + 60, "jti": "x", "cnf": {"jkt": "x"}}, new_key(), algorithm="ES256")
    assert agents["support-assistant"].call(forged, "repo.delete").status_code == 401


def test_aws_session_policy_matches_scopes():
    p = session_policy(["tickets.read", "db.rotate_password"])
    actions = [a for s in p["Statement"] for a in s["Action"]]
    assert "secretsmanager:RotateSecret" in actions and "dynamodb:Query" in actions
    assert all(s["Resource"] != "*" for s in p["Statement"])
    json.dumps(p)
    with pytest.raises(ValueError):
        session_policy(["calendar.read"])
