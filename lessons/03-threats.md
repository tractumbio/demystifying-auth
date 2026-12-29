# Lesson 3: Threats

Run each example as you read. Most show a weak version next to a fixed one.

## 1. Stolen password database

**Attack:** copy the database, then hash a wordlist and look for matches. Without salts, one pass tests every user.

**Defence:** a unique salt and a slow, memory-hard hash.

**Code:** [`password_storage.py`](../examples/password_storage.py)

## 2. Guessing and credential stuffing

**Attack:** try common passwords, or pairs leaked from another site. Different error messages also reveal which accounts exist.

**Defence:** throttle by account *and* source, check new passwords against breach lists, give one generic error, and add a second factor. A hard lockout lets attackers lock out real users, so prefer a temporary delay.

**Code:** [`login_throttle.py`](../examples/login_throttle.py)

## 3. Replay

**Attack:** record a valid login message and send it again. Hashing the password first does not help, because the hash becomes the password.

**Defence:** TLS, plus a random challenge that is accepted once.

**Code:** [`challenge_response.py`](../examples/challenge_response.py)

## 4. One-time-code abuse

**Attack:** reuse a code inside its time window, or trick the user into typing it into a fake page.

**Defence:** accept each time step once and throttle guesses. This does not stop live phishing; see threat 8.

**Code:** [`totp.py`](../examples/totp.py)

## 5. Session fixation and theft

**Attack:** plant a known session identifier in the victim's browser, wait for them to log in, then use it. Theft through malware or script injection skips login altogether.

**Defence:** issue a new identifier at login, set cookie protections, use short lifetimes, and ask again before sensitive actions.

**Code:** [`sessions.py`](../examples/sessions.py)

## 6. Token forgery

**Attack:** edit a JWT and set its header to `alg: none`, so a careless server skips the signature.

**Defence:** fix the algorithm on the server and check signature, expiry, issuer and audience.

**Code:** [`signed_tokens.py`](../examples/signed_tokens.py)

## 7. Authorization code interception

**Attack:** a malicious app on the same phone catches the OAuth redirect and redeems the code first.

**Defence:** PKCE ties the code to a secret held by the app that started the login. Match redirect addresses exactly.

**Code:** [`pkce.py`](../examples/pkce.py)

## 8. Phishing and relay

**Attack:** a lookalike site passes everything the user types to the real site, including one-time codes.

**Defence:** passkeys or security keys. The browser includes the real origin in what gets signed, so the proof fails elsewhere.

**Code:** [`passkey_origin.py`](../examples/passkey_origin.py)

## Threats that code alone does not fix

- **Push fatigue:** repeated prompts until someone taps "approve". Use number matching or passkeys.
- **SIM swapping:** the attacker takes over a phone number and receives SMS codes. Avoid SMS for valuable accounts.
- **Help-desk impersonation:** someone talks support into a reset. Require strong identity checks for recovery.

## Summary

| Threat | Password | Password + TOTP | Passkey |
|---|---|---|---|
| Reused password | Exposed | Mostly protected | Protected |
| Server database stolen | Hash can be attacked | TOTP secrets are at risk too | Only public keys leak |
| Live phishing relay | Exposed | Exposed | Protected |
| Session stolen after login | Exposed | Exposed | Exposed |

The last row matters: no login method protects a session that is stolen afterwards.

Next: [Exercises](04-exercises.md)
