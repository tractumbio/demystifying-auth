"""Why you can't just guess the wifi password at the router.

The obvious attack: type passwords at the network until one works. This script
shows why that gets you nowhere, and why the real attack happens offline instead.

Teaching code. Run it against a hotspot you created yourself.
"""
import time

COMMON = ["123456", "password", "qwerty", "letmein", "iloveyou", "admin"]


def guess_at_router(password, real_password):
    """One online guess. Each attempt needs a full back-and-forth with the
    router, and the router answers slowly and can lock you out. Model that as
    one second per try (real hardware is often slower)."""
    time.sleep(0.2)  # shortened for the demo; a real router is slower
    return password == real_password


if __name__ == "__main__":
    REAL = "Tr0ub4dor&3xplorer-vast-ridge"  # a long passphrase on your test AP
    print("Trying common passwords directly at the router...\n")
    start = time.time()
    for word in COMMON:
        ok = guess_at_router(word, REAL)
        print(f"  {word:<10} -> {'in!' if ok else 'rejected, wait for the next try'}")
        if ok:
            break
    print(f"\n{len(COMMON)} tries took {time.time() - start:.1f}s at ~0.2s each.")

    rate = 5  # optimistic online guesses per second
    space = 95 ** 12  # a 12-char passphrase from the printable keys
    years = space / rate / 60 / 60 / 24 / 365
    print(f"A 12-character passphrase is about {space:.0e} possibilities.")
    print(f"At {rate} guesses a second, that's roughly {years:.0e} years.")
    print("\nThe router is the slow door. So attackers don't knock on it.")
    print("They record one handshake and move the guessing to their own machine,")
    print("where it runs millions of times faster. That's wpa2_demo.py.")
