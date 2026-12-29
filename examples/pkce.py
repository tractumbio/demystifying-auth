"""Threat 7: a stolen OAuth authorization code, and PKCE (RFC 7636)."""
import base64
import hashlib
import hmac
import secrets


def challenge_for(verifier):
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


class AuthorizationServer:
    def __init__(self, require_pkce):
        self.require_pkce, self.codes = require_pkce, {}

    def authorize(self, user, challenge=None):
        if self.require_pkce and not challenge:
            raise ValueError("code_challenge required")
        code = secrets.token_urlsafe(32)
        self.codes[code] = (user, challenge)
        return code

    def redeem(self, code, verifier=""):
        user, challenge = self.codes.pop(code, (None, None))  # single use
        if user is None:
            return None
        if challenge and not hmac.compare_digest(challenge_for(verifier), challenge):
            return None
        return f"access token for {user}"


if __name__ == "__main__":
    weak = AuthorizationServer(require_pkce=False)
    print("Without PKCE, thief gets:", weak.redeem(weak.authorize("ana")))
    server = AuthorizationServer(require_pkce=True)
    verifier = secrets.token_urlsafe(32)  # never leaves the real app until redemption
    stolen = server.authorize("ana", challenge_for(verifier))
    print("With PKCE, thief gets:   ", server.redeem(stolen, "a guess"))
    code = server.authorize("ana", challenge_for(verifier))
    print("With PKCE, real app gets:", server.redeem(code, verifier))
