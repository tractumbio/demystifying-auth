"""WPA3-Personal (SAE): a handshake with no offline attack.

WPA2's weakness: a captured handshake can be guessed against forever, offline.
WPA3 uses SAE (Simultaneous Authentication of Equals), a password-authenticated
key exchange. Both sides compute the SAME secret from the password without ever
sending anything a listener can test. A wrong guess reveals nothing, and the
only way to try a guess is live, against the router, one at a time.

This is a simplified, faithful model over a prime field. Real SAE (RFC 7664)
runs the same idea on an elliptic curve. Standard library only.

Teaching code. Use it to understand the math, not as a wifi stack.
"""
import hashlib
import secrets

# A 2048-bit safe prime (RFC 3526, MODP group 14). Q is the prime subgroup order.
P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
Q = (P - 1) // 2


def H(*parts):
    """Hash a list of labelled values to an integer."""
    h = hashlib.sha256()
    for x in parts:
        if isinstance(x, int):
            x = x.to_bytes((x.bit_length() + 7) // 8 or 1, "big")
        elif isinstance(x, str):
            x = x.encode()
        h.update(len(x).to_bytes(4, "big") + x)
    return int.from_bytes(h.digest(), "big")


def password_element(password, ssid):
    """Turn the password into a group element both sides can derive. Everyone
    with the password gets the same point; nobody else can. (Real SAE hashes
    onto a curve; here we square into the prime-order subgroup.)"""
    return pow(H("SAE", password, ssid), 2, P)


def commit(pwe):
    """One side's public commitment. Two secrets: a private 'rand' and a 'mask'
    that hides it. scalar leaks rand+mask, element hides rand behind the mask."""
    rand = secrets.randbelow(Q - 1) + 1
    mask = secrets.randbelow(Q - 1) + 1
    scalar = (rand + mask) % Q
    element = pow(pow(pwe, mask, P), P - 2, P)  # PWE^(-mask) mod P
    return rand, (scalar, element)


def shared_key(pwe, rand, peer):
    """From my secret rand and the peer's public commitment, recover the shared
    secret. (PWE^peer_scalar * peer_element) strips the peer's mask back to
    PWE^peer_rand; raising to my rand gives PWE^(rand * peer_rand) — the same
    value the peer computes. Diffie-Hellman, anchored to the password."""
    scalar, element = peer
    base = (pow(pwe, scalar, P) * element) % P      # = PWE^(peer_rand)
    return pow(base, rand, P)                       # = PWE^(rand * peer_rand)


def confirm(key, a, b):
    return H("confirm", key, a[0], a[1], b[0], b[1])


def handshake(ssid, password_a, password_b):
    """Run both sides. They agree on a key only if the passwords match."""
    pwe_a = password_element(password_a, ssid)
    pwe_b = password_element(password_b, ssid)
    rand_a, commit_a = commit(pwe_a)
    rand_b, commit_b = commit(pwe_b)                # commitments cross the air
    key_a = shared_key(pwe_a, rand_a, commit_b)
    key_b = shared_key(pwe_b, rand_b, commit_a)
    ok = confirm(key_a, commit_a, commit_b) == confirm(key_b, commit_a, commit_b)
    transcript = (ssid, commit_a, commit_b)         # all a listener ever sees
    return ok, transcript


def offline_dictionary_attack(transcript, wordlist):
    """The WPA2 attack, attempted on WPA3. It fails on every guess.

    The listener has only the two commitments. To check a password they'd need
    the shared key, which is PWE^(rand_a * rand_b). From the transcript they can
    at best rebuild PWE^rand_a and PWE^rand_b — but combining those into
    PWE^(rand_a * rand_b) is the Diffie-Hellman problem. There is no value in
    the transcript to test a guess against. So no guess can be confirmed here."""
    ssid, (sa, ea), (sb, eb) = transcript
    for guess in wordlist:
        pwe = password_element(guess, ssid)
        _pub_a = (pow(pwe, sa, P) * ea) % P   # PWE^rand_a, if the guess were right
        _pub_b = (pow(pwe, sb, P) * eb) % P   # PWE^rand_b
        # need PWE^(rand_a*rand_b) from those two -> Diffie-Hellman -> infeasible.
        # nothing to compare against -> cannot accept or reject this guess.
    return None


if __name__ == "__main__":
    SSID = "CoffeeHouse_Guest"

    ok, transcript = handshake(SSID, "sunshine2019", "sunshine2019")
    print("Same password on both sides -> key agreed, connection made:", ok)

    bad, _ = handshake(SSID, "sunshine2019", "wrong-guess")
    print("Different passwords        -> handshake refused:          ", not bad)

    print("\nNow the attacker records the exchange and tries WPA2's trick.")
    wordlist = ["123456", "password", "sunshine2019", "letmein"]
    result = offline_dictionary_attack(transcript, wordlist)
    print(f"Offline guesses tried: {len(wordlist)} (incl. the real password)")
    print("Cracked offline:", result if result else "nothing — not even the correct one")

    print("\nWhy: the captured handshake holds no tag to grind. Testing a guess")
    print("means solving Diffie-Hellman, or going back to the router for one")
    print("live try. WPA3 turns an offline attack of billions a second into an")
    print("online one of a few a minute — slow enough that even weak passwords")
    print("get a fighting chance.")
