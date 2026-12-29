# Lesson 1: Timeline

Each method below solved a problem with the one before it, and most left a new one behind.

| Year | Development | Why it mattered |
|---|---|---|
| 1961 | MIT's CTSS gives users passwords | People sharing one computer could keep files private. The passwords were stored readable, and in 1962 a user printed the whole list. |
| Late 1960s | Cambridge stores passwords through a one-way function | A stolen password file no longer reveals passwords directly. |
| 1976 | Diffie and Hellman publish public-key cryptography | Opens the way to proving identity without sharing a secret. |
| 1978 | Needham–Schroeder protocol | Authentication over a network using keys and nonces. |
| 1979 | Morris and Thompson describe salted Unix password hashing | The same password no longer produces the same hash for everyone. |
| 1981 | Lamport's one-time password scheme | An overheard password cannot be used again. |
| 1980s | Hardware code tokens and Kerberos | Possession becomes a second factor; tickets give single sign-on inside an organization. |
| 1994 | Browser cookies | The web can remember a login, so stealing a session becomes as useful as stealing a password. |
| 1999 | bcrypt | Password hashing becomes deliberately slow, with an adjustable cost. |
| 2005 | SAML 2.0, OpenID, HOTP (RFC 4226) | Login moves across organizations; one-time codes get an open standard. |
| 2009 | RockYou breach | About 32 million plaintext passwords leak and become a standard guessing list. |
| 2011 | TOTP (RFC 6238) | Time-based codes on any phone, without a special token. |
| 2012 | OAuth 2.0 (RFC 6749) | Apps get limited access without seeing the user's password. |
| 2014 | OpenID Connect; FIDO U2F | A standard login layer on OAuth; security keys that resist phishing. |
| 2015 | JWT (RFC 7519), PKCE (RFC 7636), Argon2 wins the Password Hashing Competition | Portable signed tokens, safer mobile login, memory-hard hashing. |
| 2017 | NIST SP 800-63B, revision 3 | US guidance drops routine password expiry and composition rules, and calls for checking against known-breached passwords. |
| 2019 | WebAuthn becomes a W3C standard | Public-key login works in ordinary browsers. |
| 2022 | Apple, Google and Microsoft back passkeys | Synced credentials make public-key login practical for consumers. |
| 2025 | OAuth security best practice (RFC 9700); NIST SP 800-63, revision 4 | A decade of attack lessons is written into the guidance. |

## Four eras

1. **Shared secret:** you and the server both know the password.
2. **Protected secret:** the server keeps only a slow, salted hash.
3. **Added factor:** a code or device backs up the password.
4. **No shared secret:** your device signs a challenge, and the server holds only a public key.

The old eras have not ended. Many systems today run all four at once, and attackers choose
the weakest one available.

## Check yourself

- Which developments protect a password *in storage*, and which protect it *in transit*?
- Why did cookies create a new target, even for sites with strong passwords?

Next: [Principles](02-principles.md)
