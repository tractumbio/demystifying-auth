"""Threat 5: session fixation."""
import secrets


class Site:
    def __init__(self, rotate_on_login):
        self.rotate, self.sessions = rotate_on_login, {}

    def visit(self):
        sid = secrets.token_urlsafe(32)
        self.sessions[sid] = None  # not logged in yet
        return sid

    def login(self, sid, user):
        """Called after the user's credentials have been checked."""
        if sid not in self.sessions:
            raise KeyError("unknown session")
        if self.rotate:  # FIXED: drop the old identifier and issue a new one
            del self.sessions[sid]
            sid = secrets.token_urlsafe(32)
        self.sessions[sid] = user
        return sid

    def whoami(self, sid):
        return self.sessions.get(sid)


def fixation(site):
    planted = site.visit()       # the attacker gets an identifier...
    site.login(planted, "ana")   # ...and the victim logs in while using it
    return site.whoami(planted)  # who is the attacker now?


if __name__ == "__main__":
    print("Same identifier kept: attacker is", fixation(Site(rotate_on_login=False)))
    print("New one at login:     attacker is", fixation(Site(rotate_on_login=True)))
    print("Cookie: Set-Cookie: __Host-sid=...; Path=/; Secure; HttpOnly; SameSite=Lax")
