"""Runs the whole story in one process: broker, tool server, two agents, three users.

    python demo.py
"""
from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from agent.client import AgentClient
from broker.app import Broker, create_app, load_policy
from broker.crypto import dpop_proof, new_key, public_jwk
from broker.demo_idp import ISSUER as IDP_ISSUER
from broker.demo_idp import DemoIdP
from tools.server import create_tool_app

ADMIN = "demo-admin-token"


def build():
    idp = DemoIdP()
    broker = Broker(load_policy(Path(__file__).parent / "config" / "policy.yaml"),
                    {IDP_ISSUER: idp.key.public_key()})
    bclient = TestClient(create_app(broker, ADMIN), base_url="http://broker.testserver")
    tclient = TestClient(create_tool_app(bclient), base_url="http://tools.testserver")
    agents = {}
    for name in ("support-assistant", "ops-agent"):
        a = AgentClient(name, bclient, tclient)
        bclient.post(f"/agents/{name}", json={"jwk": public_jwk(a.key)}, headers={"X-Admin-Token": ADMIN})
        agents[name] = a
    return idp, broker, bclient, tclient, agents


def scenarios():
    idp, broker, bclient, tclient, agents = build()
    support, ops = agents["support-assistant"], agents["ops-agent"]
    alice, bob, carol = idp.token("alice"), idp.token("bob"), idp.token("carol")
    rows = []

    def row(name, resp, expect):
        ok = resp.status_code == expect
        detail = resp.json().get("error") or resp.json().get("detail") or resp.json().get("result", "")
        rows.append((name, resp.status_code, expect, ok, str(detail)[:70]))
        return resp

    r = row("1. support agent gets a task token for alice (tickets.read, email.send)",
            support.request_token(alice, ["tickets.read", "email.send"], "answer ticket 4711"), 200)
    tok = r.json()["access_token"]
    row("   ... reads tickets with it", support.call(tok, "tickets.read"), 200)
    row("2. injected agent tries repo.delete with the same token", support.call(tok, "repo.delete"), 403)
    row("3. support agent asks for repo.delete (not in its role)",
        support.request_token(alice, ["repo.delete"], "cleanup"), 403)
    row("4. ops agent acting for carol asks db.rotate_password (carol may not)",
        ops.request_token(carol, ["db.rotate_password"], "rotate db"), 403)
    r = row("5. ops agent acting for bob asks db.rotate_password: needs approval",
            ops.request_token(bob, ["db.rotate_password"], "rotate prod db password"), 400)
    ap = r.json()["approval_id"]
    row("   ... alice cannot approve bob's request",
        bclient.post(f"/approvals/{ap}", json={"approve": True}, headers={"Authorization": f"Bearer {alice}"}), 404)
    row("   ... bob approves", bclient.post(f"/approvals/{ap}", json={"approve": True},
                                           headers={"Authorization": f"Bearer {bob}"}), 200)
    r = row("   ... agent collects a single-use token",
            ops.request_token(bob, ["db.rotate_password"], "rotate prod db password", approval_id=ap), 200)
    hot = r.json()["access_token"]
    row("   ... rotates the password", ops.call(hot, "db.rotate_password"), 200)
    row("   ... tries again with the same token", ops.call(hot, "db.rotate_password"), 403)
    row("6. attacker steals alice's token, uses it with their own key",
        support.call(tok, "tickets.read", key=new_key()), 401)
    url = str(tclient.base_url.join("/tools/tickets.read"))
    proof = dpop_proof(support.key, "POST", url, tok)
    tclient.post("/tools/tickets.read", headers={"Authorization": f"DPoP {tok}", "DPoP": proof})
    row("7. attacker replays a captured request (same DPoP proof)",
        tclient.post("/tools/tickets.read", headers={"Authorization": f"DPoP {tok}", "DPoP": proof}), 401)
    rogue = AgentClient("ops-agent", bclient, tclient)  # right name, wrong key
    row("8. rogue process claims to be ops-agent", rogue.request_token(bob, ["tickets.read"], "x"), 400)
    bclient.post("/agents/ops-agent/suspend", headers={"X-Admin-Token": ADMIN})
    row("9. ops agent suspended (kill switch): new token refused",
        ops.request_token(bob, ["tickets.read"], "after suspension"), 403)
    return rows, broker, tclient


def main() -> int:
    rows, broker, _ = scenarios()
    width = max(len(r[0]) for r in rows)
    for name, got, _want, ok, detail in rows:
        print(f"{'PASS' if ok else 'FAIL'}  {name:<{width}}  HTTP {got}  {detail}")
    print(f"\n{sum(r[3] for r in rows)}/{len(rows)} as expected; {len(broker.events)} audit events")
    return 0 if all(r[3] for r in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
