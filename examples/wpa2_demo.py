"""WPA2-Personal: how the handshake proves the password without sending it,
and how a captured handshake is cracked offline.

Teaching code for a network YOU own. Create a test hotspot, set its password,
and attack that. Capturing or deauthenticating a network you don't own is
illegal in most countries. Test only what is yours.

Standard library only. The algorithm matches the Wi-Fi standard (IEEE 802.11i).
"""
import hashlib
import hmac
import time


def pmk(passphrase, ssid):
    """The slow step. Turns the wifi password into a 32-byte key.

    PBKDF2 runs HMAC-SHA1 4096 times. That slowness is deliberate: it is what
    makes guessing expensive. The network name (SSID) is mixed in as the salt,
    so the same password on two differently-named networks gives different keys.
    """
    return hashlib.pbkdf2_hmac("sha1", passphrase.encode(), ssid.encode(), 4096, 32)


def prf512(key, label, data):
    out = b""
    for i in range(4):  # 4 blocks of 20 bytes, truncated to 64
        out += hmac.new(key, label + b"\x00" + data + bytes([i]), hashlib.sha1).digest()
    return out[:64]


def ptk(pmk_key, ap_mac, client_mac, ap_nonce, client_nonce):
    """Both sides mix the shared key with two random numbers (nonces) and the
    two device addresses. The nonces are fresh each time, so the result is
    never the same twice: a recording can't be replayed."""
    data = min(ap_mac, client_mac) + max(ap_mac, client_mac) + \
        min(ap_nonce, client_nonce) + max(ap_nonce, client_nonce)
    return prf512(pmk_key, b"Pairwise key expansion", data)


def mic(ptk_key, eapol):
    """The tag the client sends to prove it has the key. It's a one-way
    fingerprint of the message, keyed by the first 16 bytes of the PTK.
    You can't run it backwards to recover the key."""
    return hmac.new(ptk_key[:16], eapol, hashlib.sha1).digest()[:16]


# --- What an attacker records from the air: everything except the password ---
class Handshake:
    def __init__(self, ssid, ap_mac, client_mac, ap_nonce, client_nonce, eapol, seen_mic):
        self.ssid, self.ap_mac, self.client_mac = ssid, ap_mac, client_mac
        self.ap_nonce, self.client_nonce, self.eapol = ap_nonce, client_nonce, eapol
        self.seen_mic = seen_mic  # the tag the real client sent

    def matches(self, guess):
        """Try one password: derive the key, compute the tag, compare it to the
        one we captured. No network needed — this runs entirely offline."""
        k = ptk(pmk(guess, self.ssid), self.ap_mac, self.client_mac,
                self.ap_nonce, self.client_nonce)
        return hmac.compare_digest(mic(k, self.eapol), self.seen_mic)


def capture(ssid, password):
    """Stand in for a real capture. In the lab you'd record this off your own
    hotspot; here we build it so the demo runs anywhere. The password is used
    only to make the tag, and is NOT stored in what the attacker gets."""
    ap_mac, client_mac = b"\xaa" * 6, b"\xbb" * 6
    ap_nonce, client_nonce = b"\x11" * 32, b"\x22" * 32
    eapol = b"\x02\x03\x00\x75" + b"\x00" * 95  # a stand-in handshake frame
    k = ptk(pmk(password, ssid), ap_mac, client_mac, ap_nonce, client_nonce)
    return Handshake(ssid, ap_mac, client_mac, ap_nonce, client_nonce, eapol, mic(k, eapol))


def dictionary_attack(handshake, wordlist):
    for word in wordlist:
        if handshake.matches(word):
            return word
    return None


if __name__ == "__main__":
    SSID, PASSWORD = "CoffeeHouse_Guest", "sunshine2019"
    print(f"Lab network: {SSID!r}, password {PASSWORD!r} (you set this)\n")

    stolen = capture(SSID, PASSWORD)
    print("The attacker now has: network name, two MAC addresses, two nonces,")
    print("the handshake frame, and this tag:")
    print("  ", stolen.seen_mic.hex())
    print("The password is NOT in there. It has to be guessed.\n")

    wordlist = ["123456", "password", "qwerty", "letmein", "football", PASSWORD]
    start = time.time()
    found = dictionary_attack(stolen, wordlist)
    print(f"Tried {len(wordlist)} words in {time.time() - start:.3f}s")
    print("Cracked:" if found else "Not in this list:", found or "try a bigger list")
    print("\nWhy it worked: the password was a real word on a guessing list.")
    print("A long, random passphrase would still be sitting in no list at all.")
