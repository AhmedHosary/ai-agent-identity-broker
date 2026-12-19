"""Keys, JWK thumbprints (RFC 7638) and DPoP proofs (RFC 9449)."""
from __future__ import annotations

import base64
import hashlib
import json
import time
import uuid

import jwt
from cryptography.hazmat.primitives.asymmetric import ec


def new_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def public_jwk(key) -> dict:
    pub = key.public_key() if hasattr(key, "public_key") else key
    jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(pub))
    return {k: jwk[k] for k in ("kty", "crv", "x", "y")}


def thumbprint(jwk: dict) -> str:
    canon = json.dumps({k: jwk[k] for k in ("crv", "kty", "x", "y")}, separators=(",", ":"), sort_keys=True)
    return base64.urlsafe_b64encode(hashlib.sha256(canon.encode()).digest()).rstrip(b"=").decode()


def dpop_proof(key, method: str, url: str, access_token: str | None = None) -> str:
    claims = {"htm": method, "htu": url, "iat": int(time.time()), "jti": str(uuid.uuid4())}
    if access_token:
        claims["ath"] = base64.urlsafe_b64encode(hashlib.sha256(access_token.encode()).digest()).rstrip(b"=").decode()
    return jwt.encode(claims, key, algorithm="ES256", headers={"typ": "dpop+jwt", "jwk": public_jwk(key)})


def verify_dpop(proof: str, method: str, url: str, access_token: str | None, seen: set[str],
                max_age: int = 60) -> str:
    """Returns the proof key's thumbprint. Raises ValueError if the proof is not valid."""
    header = jwt.get_unverified_header(proof)
    if header.get("typ") != "dpop+jwt" or header.get("alg") != "ES256" or "jwk" not in header:
        raise ValueError("bad DPoP header")
    pub = jwt.algorithms.ECAlgorithm.from_jwk(json.dumps(header["jwk"]))
    claims = jwt.decode(proof, pub, algorithms=["ES256"])
    if claims.get("htm") != method or claims.get("htu") != url:
        raise ValueError("DPoP proof is for another request")
    if abs(time.time() - claims.get("iat", 0)) > max_age:
        raise ValueError("DPoP proof expired")
    if claims.get("jti") in seen:
        raise ValueError("DPoP proof replayed")
    seen.add(claims["jti"])
    if access_token is not None:
        ath = base64.urlsafe_b64encode(hashlib.sha256(access_token.encode()).digest()).rstrip(b"=").decode()
        if claims.get("ath") != ath:
            raise ValueError("DPoP proof not bound to this token")
    return thumbprint(header["jwk"])
