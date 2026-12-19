"""The broker: OAuth 2.0 Token Exchange (RFC 8693) for AI agents.

An agent never holds a long-lived key to any tool. For each task it exchanges
  * the user's token (on whose behalf it acts) and
  * its own signed assertion (who the agent is)
for a short-lived token that carries only the scopes the task needs, limited to
what both the agent and the user are allowed. The token names both parties
(sub = user, act.sub = agent), is bound to the agent's key with DPoP, and
high-risk scopes need the user's approval and work exactly once.
"""
from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

import jwt
import yaml
from fastapi import FastAPI, Form, Header, HTTPException, Request
from fastapi.responses import JSONResponse

from .crypto import new_key, public_jwk, thumbprint, verify_dpop

TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
JWT_TYPE = "urn:ietf:params:oauth:token-type:jwt"
ISSUER = "https://broker.example"


class OAuthError(Exception):
    def __init__(self, status: int, error: str, description: str, **extra):
        self.status, self.error, self.description, self.extra = status, error, description, extra


@dataclass
class Approval:
    id: str
    user: str
    agent: str
    scopes: list[str]
    task: str
    status: str = "pending"          # pending, approved, denied, used
    created: float = field(default_factory=time.time)


class Broker:
    def __init__(self, policy: dict, user_issuer_keys: dict[str, object], audit_path: str | Path | None = None):
        self.policy = policy
        self.key = new_key()
        self.kid = "broker-1"
        self.user_issuer_keys = user_issuer_keys     # iss -> public key of a trusted user IdP
        self.agents: dict[str, dict] = {}            # name -> public JWK
        self.revoked_agents: set[str] = set()
        self.approvals: dict[str, Approval] = {}
        self.used_jti: set[str] = set()
        self.seen_assertions: set[str] = set()
        self.seen_dpop: set[str] = set()
        self.audit_path = Path(audit_path) if audit_path else None
        self.events: list[dict] = []

    # --- audit -------------------------------------------------------------------------------
    def audit(self, **ev) -> None:
        ev = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **ev}
        self.events.append(ev)
        if self.audit_path:
            with self.audit_path.open("a") as f:
                f.write(json.dumps(ev, sort_keys=True) + "\n")

    # --- verification ------------------------------------------------------------------------
    def verify_user(self, token: str) -> str:
        try:
            iss = jwt.decode(token, options={"verify_signature": False}).get("iss")
            key = self.user_issuer_keys[iss]
            claims = jwt.decode(token, key, algorithms=["ES256", "RS256"], audience="agents", issuer=iss)
        except (jwt.PyJWTError, KeyError) as exc:
            raise OAuthError(400, "invalid_grant", f"subject_token rejected: {type(exc).__name__}") from exc
        return claims["sub"]

    def verify_agent(self, assertion: str) -> str:
        try:
            name = jwt.decode(assertion, options={"verify_signature": False}).get("iss")
            jwk = self.agents[name]
            pub = jwt.algorithms.ECAlgorithm.from_jwk(json.dumps(jwk))
            claims = jwt.decode(assertion, pub, algorithms=["ES256"], audience=ISSUER, issuer=name,
                                options={"require": ["exp", "jti", "sub"]})
        except (jwt.PyJWTError, KeyError) as exc:
            raise OAuthError(400, "invalid_client", f"actor_token rejected: {type(exc).__name__}") from exc
        if claims["sub"] != name or claims["exp"] - time.time() > 300:
            raise OAuthError(400, "invalid_client", "actor_token must be self-issued and short-lived")
        if claims["jti"] in self.seen_assertions:
            raise OAuthError(400, "invalid_client", "actor_token replayed")
        self.seen_assertions.add(claims["jti"])
        if name in self.revoked_agents:
            raise OAuthError(403, "access_denied", f"agent {name} is suspended")
        return name

    # --- decision ----------------------------------------------------------------------------
    def decide(self, user: str, agent: str, scopes: list[str]) -> tuple[list[str], list[str]]:
        tools = self.policy["tools"]
        agent_ok = set(self.policy["agents"].get(agent, {}).get("allowed_scopes", []))
        user_ok = set(self.policy["users"].get(user, {}).get("scopes", []))
        denied = sorted(s for s in scopes if s not in tools or s not in agent_ok or s not in user_ok)
        high = sorted(s for s in scopes if s in tools and tools[s]["risk"] == "high")
        return denied, high

    def issue(self, user: str, agent: str, scopes: list[str], task: str, jkt: str, once: bool) -> dict:
        ttl = self.policy["token"]["high_risk_ttl_seconds" if once else "ttl_seconds"]
        now = int(time.time())
        claims = {"iss": ISSUER, "sub": user, "act": {"sub": agent}, "aud": "tool-server",
                  "scope": " ".join(sorted(scopes)), "task": task[:200], "iat": now, "exp": now + ttl,
                  "jti": str(uuid.uuid4()), "cnf": {"jkt": jkt}, "once": once}
        token = jwt.encode(claims, self.key, algorithm="ES256", headers={"kid": self.kid, "typ": "at+jwt"})
        self.audit(event="token_issued", user=user, agent=agent, scopes=sorted(scopes), task=task[:200],
                   jti=claims["jti"], ttl=ttl, once=once)
        return {"access_token": token, "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
                "token_type": "DPoP", "expires_in": ttl, "scope": claims["scope"]}


def load_policy(path: str | Path) -> dict:
    return yaml.safe_load(Path(path).read_text())


def create_app(broker: Broker, admin_token: str) -> FastAPI:
    app = FastAPI(title="Agent identity broker", version="0.1.0")

    @app.exception_handler(OAuthError)
    async def oauth_error(_: Request, exc: OAuthError):
        return JSONResponse({"error": exc.error, "error_description": exc.description, **exc.extra},
                            status_code=exc.status)

    def require_admin(token: str | None):
        if not token or token != admin_token:
            raise HTTPException(401, "admin token required")

    @app.get("/jwks")
    def jwks():
        return {"keys": [{**public_jwk(broker.key), "kid": broker.kid, "alg": "ES256", "use": "sig"}]}

    @app.post("/agents/{name}")
    def register_agent(name: str, body: dict, x_admin_token: str | None = Header(default=None)):
        require_admin(x_admin_token)
        if name not in broker.policy["agents"]:
            raise HTTPException(404, "agent not in policy")
        broker.agents[name] = body["jwk"]
        broker.audit(event="agent_registered", agent=name, jkt=thumbprint(body["jwk"]))
        return {"agent": name, "jkt": thumbprint(body["jwk"])}

    @app.post("/agents/{name}/suspend")
    def suspend(name: str, x_admin_token: str | None = Header(default=None)):
        require_admin(x_admin_token)
        broker.revoked_agents.add(name)
        broker.audit(event="agent_suspended", agent=name)
        return {"agent": name, "suspended": True}

    @app.post("/token")
    def token(request: Request,
              grant_type: str = Form(...), subject_token: str = Form(...), actor_token: str = Form(...),
              scope: str = Form(...), task: str = Form(...),
              subject_token_type: str = Form(JWT_TYPE), actor_token_type: str = Form(JWT_TYPE),
              approval_id: str | None = Form(None), dpop: str | None = Header(default=None)):
        if grant_type != TOKEN_EXCHANGE or subject_token_type != JWT_TYPE or actor_token_type != JWT_TYPE:
            raise OAuthError(400, "unsupported_grant_type", "only JWT token exchange is supported")
        user = broker.verify_user(subject_token)
        agent = broker.verify_agent(actor_token)
        if not dpop:
            raise OAuthError(400, "invalid_dpop_proof", "a DPoP proof is required")
        try:
            jkt = verify_dpop(dpop, "POST", str(request.url), None, broker.seen_dpop)
        except (ValueError, jwt.PyJWTError) as exc:
            raise OAuthError(400, "invalid_dpop_proof", str(exc)) from exc
        if jkt != thumbprint(broker.agents[agent]):
            raise OAuthError(400, "invalid_dpop_proof", "DPoP key is not the agent's registered key")

        scopes = sorted(set(scope.split()))
        denied, high = broker.decide(user, agent, scopes)
        if denied:
            broker.audit(event="token_denied", user=user, agent=agent, scopes=scopes, denied=denied, task=task[:200])
            raise OAuthError(403, "invalid_scope", "not allowed for this agent and user", denied=denied)
        if high:
            ap = broker.approvals.get(approval_id or "")
            if ap is None:
                ap = Approval(str(uuid.uuid4()), user, agent, scopes, task)
                broker.approvals[ap.id] = ap
                broker.audit(event="approval_requested", user=user, agent=agent, scopes=scopes, approval=ap.id,
                             task=task[:200])
                raise OAuthError(400, "authorization_pending", "user approval required for high-risk scopes",
                                 approval_id=ap.id, high_risk=high)
            if (ap.user, ap.agent, ap.scopes) != (user, agent, scopes):
                raise OAuthError(400, "invalid_request", "approval does not match this request")
            if ap.status == "pending":
                raise OAuthError(400, "authorization_pending", "waiting for the user", approval_id=ap.id)
            if ap.status != "approved":
                raise OAuthError(403, "access_denied", f"approval {ap.status}")
            ap.status = "used"
            return broker.issue(user, agent, scopes, task, jkt, once=True)
        return broker.issue(user, agent, scopes, task, jkt, once=False)

    @app.get("/approvals")
    def list_approvals(authorization: str = Header(...)):
        user = broker.verify_user(authorization.removeprefix("Bearer "))
        return [vars(a) for a in broker.approvals.values() if a.user == user and a.status == "pending"]

    @app.post("/approvals/{approval_id}")
    def decide_approval(approval_id: str, body: dict, authorization: str = Header(...)):
        user = broker.verify_user(authorization.removeprefix("Bearer "))
        ap = broker.approvals.get(approval_id)
        if ap is None or ap.user != user:
            raise HTTPException(404, "no such approval")
        if ap.status != "pending":
            raise HTTPException(409, f"approval already {ap.status}")
        ap.status = "approved" if body.get("approve") is True else "denied"
        broker.audit(event=f"approval_{ap.status}", user=user, agent=ap.agent, scopes=ap.scopes, approval=ap.id)
        return {"id": ap.id, "status": ap.status}

    @app.post("/introspect")
    def introspect(token: str = Form(...), consume: bool = Form(False)):
        """RFC 7662. The tool server calls this for high-risk tokens: revocation and single use."""
        try:
            claims = jwt.decode(token, broker.key.public_key(), algorithms=["ES256"], audience="tool-server",
                                issuer=ISSUER)
        except jwt.PyJWTError:
            return {"active": False}
        if claims["act"]["sub"] in broker.revoked_agents:
            return {"active": False, "reason": "agent suspended"}
        if claims.get("once"):
            if claims["jti"] in broker.used_jti:
                return {"active": False, "reason": "single-use token already used"}
            if consume:
                broker.used_jti.add(claims["jti"])
        return {"active": True, **{k: claims[k] for k in ("sub", "scope", "exp", "jti")}, "act": claims["act"]}

    return app
