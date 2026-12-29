"""Threat 3: replaying a recorded login."""
import hashlib
import hmac
import secrets


def respond(key, challenge):
    return hmac.new(key, challenge, hashlib.sha256).digest()


class WeakServer:
    """WEAK: the proof never changes, so a recording works forever."""

    def __init__(self, key):
        self.expected = hashlib.sha256(key).digest()

    def login(self, proof):
        return hmac.compare_digest(proof, self.expected)


class NonceServer:
    """FIXED: each proof answers a fresh challenge that is accepted once."""

    def __init__(self, key):
        self.key, self.pending = key, set()

    def challenge(self):
        nonce = secrets.token_bytes(16)
        self.pending.add(nonce)
        return nonce

    def login(self, nonce, proof):
        if nonce not in self.pending:
            return False
        self.pending.remove(nonce)
        return hmac.compare_digest(proof, respond(self.key, nonce))


if __name__ == "__main__":
    key = secrets.token_bytes(32)
    weak = WeakServer(key)
    recorded = hashlib.sha256(key).digest()
    print("Weak:  login", weak.login(recorded), "| replay", weak.login(recorded))
    server = NonceServer(key)
    nonce = server.challenge()
    proof = respond(key, nonce)
    print("Fixed: login", server.login(nonce, proof), "| replay", server.login(nonce, proof))
