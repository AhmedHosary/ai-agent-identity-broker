"""What an agent runtime does: prove who it is, ask for a task-scoped token, call tools with DPoP."""
from __future__ import annotations

import time
import uuid

import httpx
import jwt

from broker.app import ISSUER, JWT_TYPE, TOKEN_EXCHANGE
from broker.crypto import dpop_proof, new_key


class AgentClient:
    def __init__(self, name: str, broker: httpx.Client, tools: httpx.Client, key=None):
        self.name = name
        self.key = key or new_key()
        self.broker = broker
        self.tools = tools

    def assertion(self) -> str:
        now = int(time.time())
        return jwt.encode({"iss": self.name, "sub": self.name, "aud": ISSUER, "iat": now, "exp": now + 60,
                           "jti": str(uuid.uuid4())}, self.key, algorithm="ES256")

    def request_token(self, user_token: str, scopes: list[str], task: str, approval_id: str | None = None):
        url = str(self.broker.base_url.join("/token"))
        data = {"grant_type": TOKEN_EXCHANGE, "subject_token": user_token, "subject_token_type": JWT_TYPE,
                "actor_token": self.assertion(), "actor_token_type": JWT_TYPE, "scope": " ".join(scopes),
                "task": task}
        if approval_id:
            data["approval_id"] = approval_id
        return self.broker.post("/token", data=data, headers={"DPoP": dpop_proof(self.key, "POST", url)})

    def call(self, token: str, tool: str, args: dict | None = None, key=None):
        url = str(self.tools.base_url.join(f"/tools/{tool}"))
        proof = dpop_proof(key or self.key, "POST", url, token)
        return self.tools.post(f"/tools/{tool}", json=args or {},
                               headers={"Authorization": f"DPoP {token}", "DPoP": proof})
