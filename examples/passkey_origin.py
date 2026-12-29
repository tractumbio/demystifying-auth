"""Threat 8: phishing. A simplified model of WebAuthn, not an implementation.

Real authenticators also scope keys to a site, so a lookalike normally cannot
request a signature at all. This model shows the server's check on its own.
"""
import json
import secrets

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

REAL, FAKE = "https://bank.example", "https://bank-login.example"


class Device:
    def __init__(self):
        self._private = Ed25519PrivateKey.generate()
        self.public = self._private.public_key()

    def sign_in(self, browser_origin, challenge):
        """The browser fills in the origin; neither page nor user can alter it."""
        data = json.dumps({"origin": browser_origin, "challenge": challenge}).encode()
        return data, self._private.sign(data)


class Bank:
    def __init__(self, public_key):
        self.public_key, self.pending = public_key, set()

    def challenge(self):
        value = secrets.token_urlsafe(32)
        self.pending.add(value)
        return value

    def login(self, data, signature):
        try:
            self.public_key.verify(signature, data)
        except InvalidSignature:
            return False
        signed = json.loads(data)
        if signed["challenge"] not in self.pending:
            return False
        self.pending.remove(signed["challenge"])
        return signed["origin"] == REAL


if __name__ == "__main__":
    device = Device()
    bank = Bank(device.public)
    print("Real site:       ", bank.login(*device.sign_in(REAL, bank.challenge())))
    # The fake site fetches a genuine challenge and relays the victim's answer.
    print("Phishing relay:  ", bank.login(*device.sign_in(FAKE, bank.challenge())))
    data, signature = device.sign_in(FAKE, bank.challenge())
    edited = data.replace(FAKE.encode(), REAL.encode())
    print("Relay, edited:   ", bank.login(edited, signature))
