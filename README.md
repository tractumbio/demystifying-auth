# Demystifying authentication

A show-and-tell series on how a machine decides it's really *you*, one method at a
time: the everyday thing, the problem underneath, and how it's solved, with the
actual maths and short, runnable code. By Dr. Adrian Cioanca.

## ▶ Read it at **[tractumbio.github.io/demystifying-auth](https://tractumbio.github.io/demystifying-auth/)**

## The walks

| | Walk | What it covers |
|---|---|---|
| 1 | [**Wi-Fi security**](https://tractumbio.github.io/demystifying-auth/wifi.html) | Proving you know the password without ever sending it. WPA2, why a weak passphrase falls to an offline crack, and how WPA3 closes the hole. |
| 2 | [**Face authentication**](https://tractumbio.github.io/demystifying-auth/biometrics.html) | Turning a face into 512 numbers and measuring sameness. Scary good, and the record is permanent. |

Each walk follows the same shape: **the idea** in plain words, **the maths** in a
few lines, and **the code** you can run (and that tries to break what it just built).

## Run the code

Each walk ends with a *Replicate it yourself* section. The short version:

**Wi-Fi** — standard library only, Python 3.10+:

```bash
python3 examples/wpa2_demo.py          # build a 4-way handshake, then crack it offline
python3 examples/wpa2_online_guess.py  # why guessing at the router instead is hopeless
python3 examples/wpa3_demo.py          # WPA3: the same key, and the offline attack dies
```

**Faces** — needs a few packages and two pretrained models (the faces walk has the
exact download lines):

```bash
pip install numpy opencv-python-headless onnxruntime
# then follow "Replicate it yourself" on the faces page
```

## Build the site

The pages are [Quarto](https://quarto.org) documents whose numbers and outputs are
computed when the page is built, so nothing is pasted in. Executed cell outputs are
cached in `_freeze/`, so a render or CI build reproduces the pages without re-running
the heavy parts.

```bash
quarto render            # builds the static site into _site/
quarto publish gh-pages  # deploys to GitHub Pages
```

Brand styling lives in `tractumbio.scss`.

## Also in here

The longer written course this grew out of: `lessons/` (timeline, principles,
threats, exercises), extra `examples/` scripts (password storage, TOTP, sessions,
JWT `alg: none`, PKCE, passkeys) with `tests/`, and a single-page build in
`course.html`.

## Safety

Everything runs in memory against made-up accounts and networks. The scripts are
teaching models, not libraries: in production, use a maintained authentication
library or provider. Only ever test systems and networks you own, or have written
permission to test.
