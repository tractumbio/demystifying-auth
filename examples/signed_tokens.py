"""Threat 6: forging a JWT with alg: none."""
import base64
import hashlib
import hmac
import json
import secrets
import time


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sign(message, key):
    return b64(hmac.new(key, message.encode(), hashlib.sha256).digest())


def issue(claims, key):
    header = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = f"{header}.{b64(json.dumps(claims).encode())}"
    return f"{body}.{sign(body, key)}"


def verify_weak(token, key):
    """WEAK: lets the token decide whether it needs a signature."""
    header, payload, signature = token.split(".")
    if json.loads(unb64(header))["alg"] != "none":
        if not hmac.compare_digest(signature, sign(f"{header}.{payload}", key)):
            raise ValueError("bad signature")
    return json.loads(unb64(payload))


def verify(token, key, audience, now=None):
    """FIXED: the server sets the algorithm, then checks the claims."""
    header, payload, signature = token.split(".")
    if json.loads(unb64(header)).get("alg") != "HS256":
        raise ValueError("unexpected algorithm")
    expected = sign(f"{header}.{payload}", key)
    if not hmac.compare_digest(signature.encode(), expected.encode()):
        raise ValueError("bad signature")
    claims = json.loads(unb64(payload))
    if claims.get("aud") != audience:
        raise ValueError("wrong audience")
    if claims.get("exp", 0) <= (time.time() if now is None else now):
        raise ValueError("expired")
    return claims


def forge(claims):
    return f"{b64(json.dumps({'alg': 'none'}).encode())}.{b64(json.dumps(claims).encode())}."


if __name__ == "__main__":
    key = secrets.token_bytes(32)
    claims = {"sub": "ana", "aud": "shop", "exp": time.time() + 300}
    fake = forge({**claims, "sub": "admin"})
    print("Weak check accepts forgery as:", verify_weak(fake, key)["sub"])
    try:
        verify(fake, key, "shop")
    except ValueError as error:
        print("Fixed check rejects it:", error)
    print("Genuine token still works:", verify(issue(claims, key), key, "shop")["sub"])
