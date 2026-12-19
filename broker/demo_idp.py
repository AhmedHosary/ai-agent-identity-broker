"""A stand-in for the company identity provider: signs user tokens for the demo and tests.
In a real deployment the user token comes from Keycloak, Entra ID, Okta, etc."""
from __future__ import annotations

import time

import jwt

from .crypto import new_key

ISSUER = "https://idp.example"


class DemoIdP:
    def __init__(self):
        self.key = new_key()

    def token(self, user: str, ttl: int = 600) -> str:
        now = int(time.time())
        return jwt.encode({"iss": ISSUER, "sub": user, "aud": "agents", "iat": now, "exp": now + ttl},
                          self.key, algorithm="ES256")
