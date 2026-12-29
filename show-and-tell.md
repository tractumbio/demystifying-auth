# How does it actually know it's you?

*A show-and-tell about authentication. Part one: wifi.*

---

Hacking has been in the news a lot lately. Woolworths is the one that caught my
eye, another big retailer, another headline about customer data getting out.
Every few weeks it's someone else. We've all got a dozen accounts tied to our
real lives, and the thing standing between a stranger and all of it is one
moment: a login screen asking *"is it really you?"*

So I started wondering how that question actually gets answered. Not the
marketing version, the real one, underneath.

Here's my angle. I've spent years doing data science, the fancy stats, the
modelling, the clean notebooks. These days, as a data and AI consultant, I'm
much closer to delivery, and that changes things. Being able to *use* auth
isn't enough. It has to be embedded in the work from the start, not bolted on
at the end.

Integrating the auth pipeline into a build is one thing, and honestly the
easier thing: the hyperscalers have teams and ready-made pipelines to help you
there. What nagged at me was the layer underneath. My knowledge of the math,
the cryptography and the mechanics had gone rusty. So I did a bit of a dive.

This is me sharing what I found. **I'm not an expert.** I'm someone who felt he
needed to know how it actually works, and wrote it down.

The format for each topic is the same:

1. **The idea**, in plain words.
2. **The math**, a quick look at why it works.
3. **The code**, a short script that does it, and then tries to break it.

The passwords in the code are made up. Not yours.

---

## The question never changes

The lock keeps changing. First it was just a word, a password. Then a word
plus a code texted to your phone (that's MFA). Then a fingerprint, or your face.
And once you're *in*, there are more doors: email, wifi, the bank, each with its
own lock.

But every one of them, old or new, is asking the same thing:

> **Are you allowed to come in?**

That's the whole game. Everything below is just better and better ways to answer
it.

---

## Story one: wifi

I started with wifi because it asks the simplest version of the question.

Your home wifi has exactly one thing it wants to know: **do you know the
password?** Notice what it *doesn't* ask, who you are. You, a guest, the
neighbour you gave it to two years ago: same password, same answer, come in.

Which sounds easy to build. Except wifi is radio. It goes through the wall and
into the street. If your laptop just *said* the password out loud, everyone
nearby would have it.

So here's the real problem wifi has to solve:

> **Prove you know the password, without ever saying it.**

That turns out to be a lovely puzzle, and the answer has two generations: WPA2
and WPA3.

---

### WPA2: mix, don't send

**The idea.** When you connect, the router sends over a random number, a fresh
one every single time. Both sides mix that random number together with the
password, the same way, and compare the results. Match? You know the password.
But the password itself never crossed the air. Only the mixed result did, and
it's useless next time, because next time the random number is different.

**The math**, in three lines:

```
key     = pbkdf2_sha1(password, network_name, 4096)   # password -> key, slow on purpose
session = mix(key, router_random, your_random)         # bring in both randoms
tag     = hmac(session, message)                       # one-way: can't reverse
```

The password lives inside `key`, and `key` never leaves your device. That
`4096` is the number of times the first step repeats, it's deliberately slow,
and that slowness matters a lot in a minute.

**The code.** Checking a password is just this (full version in
[`examples/wpa2_demo.py`](examples/wpa2_demo.py)):

```python
def matches(guess, cap):
    key     = pbkdf2_sha1(guess, cap.name, 4096)
    session = mix(key, cap.router_rand, cap.your_rand)
    return hmac(session, cap.message) == cap.tag   # runs on your laptop, no router
```

#### So how is it broken?

Not by reversing the math, you can't. The weakness is that you can *guess* as
fast as your own computer allows.

The obvious attack is to just try passwords at the router. That gets you
nowhere: every attempt is a slow round-trip, and the router can lock you out. A
12-character passphrase this way would take roughly 3×10¹⁵ years. Nobody does it.

So attackers change the game. They stop talking to the router:

1. **Scan** for networks nearby.
2. **Deauth**, knock a device off for a second, so it reconnects.
3. **Listen**, and catch that reconnect handshake (four packets).
4. Now they have the **tag**, not the password.
5. **Guess offline**, on their own machine, millions of tries a second.

That last step is [`wpa2_demo.py`](examples/wpa2_demo.py): record once, then grind
a wordlist at home until the tag matches.

> ⚠️ **Only on a network you own.** The deauth step disconnects real devices.
> Doing it to a network you don't own is illegal in most countries. The way to
> learn this is to make your own hotspot, set the password, and attack *that*.
> Nothing else.

**The lesson:** once they have the handshake, the only thing between them and
your network is the password itself. A word on a guessing list falls in minutes.
A long, random passphrase sits in no list at all, so the offline attack runs
forever and finds nothing.

---

### WPA3: guess live, or not at all

WPA2's flaw was that one recording let you guess forever, offline. WPA3 (rolling
out since 2018) closes exactly that.

**The idea.** Both sides mix the password into a Diffie-Hellman exchange. They
swap *commitments*, numbers that hide a private secret, and from those, each
side computes the very same key. The password never crosses the air, and neither
does the key. There's no tag sitting in the recording to grind against.

**The math**, again three lines:

```
PWE = hash(password)        # a point both sides can derive from the password
# each side sends a commitment that hides a private number (a, then b)
K   = PWE^(a · b)           # same on both sides, because a·b = b·a
```

It's Diffie-Hellman, anchored to the password. A listener sees the commitments,
but turning them into `K` is the Diffie-Hellman problem, hard. (Real WPA3 does
this on an elliptic curve; the idea is identical.)

**The code.** Both sides reach the same key, and the WPA2 attack finds nothing
(full version in [`examples/wpa3_demo.py`](examples/wpa3_demo.py)):

```python
key_a = shared_key(pwe, rand_a, commit_b)
key_b = shared_key(pwe, rand_b, commit_a)
assert key_a == key_b                          # connected

offline_dictionary_attack(transcript, words)   # -> None, not even the real password
```

I ran it: with matching passwords the two sides agree every time, a wrong
password is refused and leaks nothing, and the offline attack that broke WPA2
confirms *nothing* here, not even the correct password.

**What actually changed:**

| | WPA2 | WPA3 |
|---|---|---|
| Where you guess | offline, at home | live, at the router |
| How fast | billions / second | a few / minute |

Billions a second becomes a few a minute. That's the difference between a weak
password falling in minutes and holding for years.

---

## That's wifi

End to end, the whole job was one thing: **prove you know a secret without ever
showing it**, and the better the method got, the less it had to reveal.

Hold onto that idea, because the next question is harder. Not *do you know a
secret*, but *are you actually you?* That's where the iPhone, and the passport,
come in.

*To be continued.*

---

### Run the code yourself

```bash
python3 examples/wpa2_demo.py          # WPA2: build a handshake, crack it offline
python3 examples/wpa2_online_guess.py  # why guessing at the router is hopeless
python3 examples/wpa3_demo.py          # WPA3: same key, and the offline attack dies
```

Standard library only (Python 3.10+). Everything runs in memory against made-up
networks. Test only what's yours.
