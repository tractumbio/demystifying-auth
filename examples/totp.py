"""Threat 4: one-time codes (RFC 6238), and stopping their reuse."""
import hashlib
import hmac
import secrets
import struct
import time


def hotp(key, counter, digits=6):
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    number = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(number % 10**digits).zfill(digits)


def totp(key, now, step=30, digits=6):
    return hotp(key, int(now) // step, digits)


class Verifier:
    def __init__(self, key, window=1):
        self.key, self.window, self.last_used = key, window, -1

    def check(self, code, now):
        """Allow slight clock drift, but accept each time step only once."""
        current = int(now) // 30
        for counter in range(max(0, current - self.window), current + self.window + 1):
            if counter > self.last_used and hmac.compare_digest(hotp(self.key, counter), code):
                self.last_used = counter
                return True
        return False


if __name__ == "__main__":
    key, now = secrets.token_bytes(20), time.time()
    code, verifier = totp(key, now), Verifier(key)
    print("Code:", code)
    print("First use accepted?", verifier.check(code, now))
    print("Reuse accepted?    ", verifier.check(code, now))
