"""A tool server (resource server) that only trusts broker-issued, DPoP-bound tokens.

Checks on every call: signature and issuer (broker JWKS), audience, expiry,
scope for this tool, DPoP proof from the key the token is bound to.
High-risk tools also ask the broker (introspection) so a suspended agent or a
second use of a single-use token is refused immediately.
"""
from __future__ import annotations

import json
import time

import httpx
import jwt
from fastapi import FastAPI, Header, HTTPException, Request

from broker.app import ISSUER
from broker.crypto import verify_dpop

HIGH_RISK = {"repo.delete", "db.rotate_password"}


def create_tool_app(broker_http: httpx.Client) -> FastAPI:
    app = FastAPI(title="Tool server", version="0.1.0")
    seen_dpop: set[str] = set()
    calls: list[dict] = []
    app.state.calls = calls
    cache: dict = {}

    def broker_key():
        if "key" not in cache:
            jwk = broker_http.get("/jwks").json()["keys"][0]
            cache["key"] = jwt.algorithms.ECAlgorithm.from_jwk(json.dumps(jwk))
        return cache["key"]

    def authorize(request: Request, tool: str, authorization: str | None, dpop: str | None) -> dict:
        if not authorization or not authorization.startswith("DPoP "):
            raise HTTPException(401, "DPoP-bound token required")
        token = authorization.removeprefix("DPoP ")
        try:
            claims = jwt.decode(token, broker_key(), algorithms=["ES256"], audience="tool-server", issuer=ISSUER)
        except jwt.PyJWTError as exc:
            raise HTTPException(401, f"invalid token: {type(exc).__name__}") from exc
        if not dpop:
            raise HTTPException(401, "DPoP proof required")
        try:
            jkt = verify_dpop(dpop, request.method, str(request.url), token, seen_dpop)
        except (ValueError, jwt.PyJWTError) as exc:
            raise HTTPException(401, f"invalid DPoP proof: {exc}") from exc
        if jkt != claims["cnf"]["jkt"]:
            raise HTTPException(401, "token is bound to another key (stolen token?)")
        if tool not in claims["scope"].split():
            raise HTTPException(403, f"scope {tool} not granted for this task")
        if tool in HIGH_RISK:
            r = broker_http.post("/introspect", data={"token": token, "consume": "true"}).json()
            if not r.get("active"):
                raise HTTPException(403, f"token not active: {r.get('reason', 'inactive')}")
        return claims

    @app.post("/tools/{tool}")
    def call_tool(tool: str, request: Request, body: dict | None = None,
                  authorization: str | None = Header(default=None), dpop: str | None = Header(default=None)):
        try:
            claims = authorize(request, tool, authorization, dpop)
        except HTTPException as exc:
            calls.append({"ts": time.time(), "tool": tool, "result": "denied", "reason": exc.detail})
            raise
        calls.append({"ts": time.time(), "tool": tool, "result": "ok", "user": claims["sub"],
                      "agent": claims["act"]["sub"], "task": claims["task"], "jti": claims["jti"]})
        return {"tool": tool, "ok": True, "on_behalf_of": claims["sub"], "agent": claims["act"]["sub"],
                "result": f"(demo) {tool} executed", "args": body or {}}

    return app
