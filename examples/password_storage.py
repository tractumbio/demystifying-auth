"""Threat 1: a stolen password database."""
import hashlib
import hmac
import os

WORDLIST = ["123456", "password", "sunshine", "letmein"]
# About 128 MiB of memory per hash. Tune cost to your own hardware.
SCRYPT = dict(n=2**17, r=8, p=1, maxmem=256 * 1024 * 1024, dklen=32)


def weak_hash(password):
    """WEAK: fast, and identical for everyone with the same password."""
    return hashlib.sha256(password.encode()).hexdigest()


def crack(stolen):
    """One pass over the wordlist tests every user at once."""
    lookup = {weak_hash(word): word for word in WORDLIST}
    return {user: lookup[h] for user, h in stolen.items() if h in lookup}


def strong_hash(password):
    """FIXED: a random salt per user and a slow, memory-hard function."""
    salt = os.urandom(16)
    return salt, hashlib.scrypt(password.encode(), salt=salt, **SCRYPT)


def verify(password, record):
    salt, expected = record
    actual = hashlib.scrypt(password.encode(), salt=salt, **SCRYPT)
    return hmac.compare_digest(actual, expected)


if __name__ == "__main__":
    stolen = {"ana": weak_hash("sunshine"), "ben": weak_hash("sunshine")}
    print("Weak hashes cracked:", crack(stolen))
    a, b = strong_hash("sunshine"), strong_hash("sunshine")
    print("Same password, same strong record?", a == b)
    print("Correct password accepted?", verify("sunshine", a))
    print("Note: a weak password is still guessable, just far more slowly.")
