"""Threat 2: password guessing and account enumeration."""
import time

from password_storage import strong_hash, verify

GENERIC_ERROR = "Incorrect username or password"


class Login:
    def __init__(self, users, limit=5, period=300, clock=time.monotonic):
        self.records = {name: strong_hash(pw) for name, pw in users.items()}
        # Checked for unknown users, so both cases do the same slow work.
        self.dummy = strong_hash("no such user")
        self.limit, self.period, self.clock = limit, period, clock
        self.failures = {}

    def attempt(self, user, password):
        now = self.clock()
        recent = [t for t in self.failures.get(user, []) if now - t < self.period]
        self.failures[user] = recent
        if len(recent) >= self.limit:
            return False, "Too many attempts. Try again later"
        matches = verify(password, self.records.get(user, self.dummy))
        if matches and user in self.records:
            self.failures.pop(user, None)
            return True, "Welcome"
        recent.append(now)
        return False, GENERIC_ERROR


if __name__ == "__main__":
    login = Login({"ana": "correct horse"}, limit=3)
    print("Unknown user:  ", login.attempt("nobody", "guess"))
    for guess in ["123456", "password", "letmein", "correct horse"]:
        print(f"ana / {guess!r}:", login.attempt("ana", guess))
    print("Even the right password waits once the limit is reached.")
