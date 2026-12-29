# Passwords to passkeys: authentication, hands-on

A short course on how systems check who you are: where each method came from, the
principles that outlast the methods, and the attacks that forced each change.
Every threat has a runnable example, and most show a weak version next to the fixed one.

## Read it as one page

Download [`course.html`](course.html) and open it in a browser. It works offline and includes all the code.
After editing a lesson or example, rebuild it with `pip install markdown pygments && python build_html.py`.

## Lessons

| # | Lesson | Covers |
|---|---|---|
| 1 | [Timeline](lessons/01-timeline.md) | From shared-computer passwords (1961) to passkeys |
| 2 | [Principles](lessons/02-principles.md) | Factors, proof, sessions, recovery, delegated login |
| 3 | [Threats](lessons/03-threats.md) | Eight attacks, each with an example and a defence |
| 4 | [Exercises](lessons/04-exercises.md) | Practice tasks, with answers |

## Run the examples

Python 3.10 or later. Only the passkey example needs a package outside the standard library.

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python examples/password_storage.py     # run one example
python -m unittest discover -s tests    # check them all
```

| Example | Shows |
|---|---|
| [`password_storage.py`](examples/password_storage.py) | Why fast, unsalted hashes fall to a wordlist |
| [`login_throttle.py`](examples/login_throttle.py) | Guessing limits and account enumeration |
| [`challenge_response.py`](examples/challenge_response.py) | Replay, and how a nonce stops it |
| [`totp.py`](examples/totp.py) | Authenticator-app codes from scratch (RFC 6238) |
| [`sessions.py`](examples/sessions.py) | Session fixation |
| [`signed_tokens.py`](examples/signed_tokens.py) | The JWT `alg: none` forgery |
| [`pkce.py`](examples/pkce.py) | Stolen OAuth authorization codes |
| [`passkey_origin.py`](examples/passkey_origin.py) | Why passkeys resist phishing when codes do not |

## Safety

The examples run entirely in memory against made-up accounts. They are teaching models,
not libraries: in production use a maintained authentication library or provider. Test only
systems you own or have written permission to test.

## Show-and-tell (Quarto)

`show-and-tell.qmd` is the talk companion: prose, typeset maths, and live code
cells whose numbers and outputs are computed when the page is built. It renders
to a static site in `_site/`, ready for any static host.

One-time setup (per machine):

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[notebook]'       # Jupyter engine, from pyproject.toml
# Quarto CLI: https://quarto.org/docs/get-started/  (v1.5+)
```

Render and publish:

```bash
quarto render                      # builds _site/ (uses cached results in _freeze/)
quarto publish gh-pages            # GitHub Pages, or:
quarto publish netlify             # Netlify, or:
# any other static host: deploy the contents of _site/
```

Committed `_freeze/` holds the executed cell outputs, so a publish or CI build
reproduces the page without the Python venv. Delete `_freeze/` and re-render to
refresh the numbers. Brand styling is in `tractumbio.scss`.
