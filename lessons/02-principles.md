# Lesson 2: Principles

## Three questions that get confused

- **Identification:** who do you claim to be? (a username)
- **Authentication:** can you prove it? (a password, a passkey)
- **Authorization:** what are you allowed to do? (permissions)

Being logged in answers only the second. Check permissions separately on every request.

## Factors

| Factor | Examples | Typical weakness |
|---|---|---|
| Something you know | Password, PIN | Guessed, reused, phished |
| Something you have | Phone, security key | Lost, stolen, SIM-swapped (for SMS) |
| Something you are | Fingerprint, face | Cannot be changed if copied |

Multi-factor means *different* categories. A password plus a security question is one factor twice.
With a passkey, a fingerprint usually just unlocks the key on the device; it is not sent to the website.

## Principles that outlast the methods

1. **Store nothing worth stealing.** Hash passwords with Argon2id, scrypt or bcrypt. Better, hold only public keys.
2. **Make every proof fresh.** A nonce, counter or timestamp stops an old proof being replayed.
3. **Bind the proof to its context.** A proof made for one site should be useless on another. This is what defeats phishing.
4. **Protect the session like the password.** Use long random identifiers, issue a new one at login, expire them, and set cookies `Secure`, `HttpOnly` and `SameSite`.
5. **Limit guessing.** Throttle attempts, and give the same answer for a wrong password and an unknown account.
6. **Let the server choose the rules.** Never let a token or client pick the algorithm used to check it.
7. **Treat recovery as a login.** An attacker will use "forgot password" if it is easier than the front door.
8. **Fail closed.** If a check errors or is missing, deny access.

## Delegated login

- **OAuth 2.0** lets an app *act* for a user with limited access. By itself it is not a login protocol.
- **OpenID Connect** adds an ID token on top, which says *who* logged in.
- **SAML** does a similar job using XML, mostly for workplace single sign-on.

## Choosing a method

| Situation | Reasonable default |
|---|---|
| Consumer site | Passkeys, with passwords and an authenticator app as fallback |
| Staff and administrators | Passkeys or security keys required, through single sign-on |
| Mobile or single-page app | OpenID Connect with the authorization code flow and PKCE |
| Service to service | Short-lived workload credentials or mutual TLS, not long-lived shared keys |

Next: [Threats](03-threats.md)
