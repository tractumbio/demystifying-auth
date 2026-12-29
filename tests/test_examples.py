import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "examples"))

import challenge_response as cr
import login_throttle as lt
import passkey_origin as po
import password_storage as ps
import pkce
import sessions
import signed_tokens as st
import totp


class Examples(unittest.TestCase):
    def test_password_storage(self):
        self.assertEqual(ps.crack({"a": ps.weak_hash("letmein")}), {"a": "letmein"})
        record = ps.strong_hash("letmein")
        self.assertNotEqual(record, ps.strong_hash("letmein"))
        self.assertTrue(ps.verify("letmein", record))
        self.assertFalse(ps.verify("wrong", record))

    def test_throttle_and_generic_error(self):
        now = [0]
        login = lt.Login({"ana": "right"}, limit=2, period=60, clock=lambda: now[0])
        self.assertEqual(login.attempt("ana", "x"), login.attempt("nobody", "x"))
        self.assertFalse(login.attempt("nobody", "no such user")[0])
        login.attempt("ana", "x")
        self.assertFalse(login.attempt("ana", "right")[0])
        now[0] = 61
        self.assertTrue(login.attempt("ana", "right")[0])

    def test_replay(self):
        key = b"k" * 32
        server = cr.NonceServer(key)
        nonce = server.challenge()
        proof = cr.respond(key, nonce)
        self.assertTrue(server.login(nonce, proof))
        self.assertFalse(server.login(nonce, proof))

    def test_totp_rfc6238_vectors(self):
        key = b"12345678901234567890"
        for now, code in [(59, "94287082"), (1111111109, "07081804"),
                          (1234567890, "89005924"), (20000000000, "65353130")]:
            self.assertEqual(totp.totp(key, now, digits=8), code)

    def test_totp_single_use(self):
        key = b"12345678901234567890"
        verifier, code = totp.Verifier(key), totp.totp(key, 59)
        self.assertTrue(verifier.check(code, 59))
        self.assertFalse(verifier.check(code, 59))

    def test_session_fixation(self):
        self.assertEqual(sessions.fixation(sessions.Site(False)), "ana")
        self.assertIsNone(sessions.fixation(sessions.Site(True)))

    def test_tokens(self):
        key = b"k" * 32
        claims = {"sub": "ana", "aud": "shop", "exp": 100}
        token = st.issue(claims, key)
        self.assertEqual(st.verify_weak(st.forge(claims), key), claims)
        self.assertEqual(st.verify(token, key, "shop", now=50), claims)
        for bad, aud, now in [(st.forge(claims), "shop", 50), (token, "other", 50),
                              (token, "shop", 100), (st.issue(claims, b"x"), "shop", 50)]:
            with self.assertRaises(ValueError):
                st.verify(bad, key, aud, now=now)

    def test_pkce_rfc7636_vector(self):
        self.assertEqual(pkce.challenge_for("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
                         "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")

    def test_pkce_blocks_thief(self):
        server = pkce.AuthorizationServer(require_pkce=True)
        challenge = pkce.challenge_for("secret")
        self.assertIsNone(server.redeem(server.authorize("ana", challenge), "guess"))
        self.assertTrue(server.redeem(server.authorize("ana", challenge), "secret"))

    def test_passkey_origin(self):
        device = po.Device()
        bank = po.Bank(device.public)
        self.assertTrue(bank.login(*device.sign_in(po.REAL, bank.challenge())))
        self.assertFalse(bank.login(*device.sign_in(po.FAKE, bank.challenge())))
        data, sig = device.sign_in(po.FAKE, bank.challenge())
        self.assertFalse(bank.login(data.replace(po.FAKE.encode(), po.REAL.encode()), sig))


if __name__ == "__main__":
    unittest.main()
