# Lesson 4: Exercises

1. **Hashing.** In `password_storage.py`, give two users the same password. Compare their weak and strong records. What does an attacker learn from each?
2. **Throttling.** `login_throttle.py` limits by account only. How could an attacker with one common password get around it?
3. **Codes.** In `totp.py`, set `window=10`. What becomes easier for users, and for attackers?
4. **Tokens.** Add an issuer (`iss`) check to `verify` in `signed_tokens.py`, with a test that rejects the wrong issuer.
5. **Design.** A clinic's staff log in with a password and an SMS code. Name the two threats you would address first, and your replacement.

<details>
<summary>Answers</summary>

1. The weak records are identical, so the attacker sees that the users share a password and cracks both at once. The strong records differ because each has its own salt.
2. Try that one password against many accounts, known as password spraying. Also limit by source and watch the overall failure rate.
3. Users with inaccurate clocks succeed more often. Attackers get more valid codes per guess, and a stolen code stays useful for longer.
4. Compare `claims.get("iss")` with a value set on the server, and raise `ValueError` if it differs.
5. A strong answer is phishing and SIM swapping, replaced by passkeys or security keys, with a recovery process that is equally strict.

</details>
