# Meet lattice — the signature scheme that hides a needle in a haystack it built itself

This repository exists because somebody asked whether a Möbius strip could sign
things. (It can't. Its fundamental group is ℤ — plain integer addition — and
"undo an addition" is not a hard problem, it's just subtraction. The interview
was over in one question.) But the question behind the question was a good one:
elliptic curves are geometry, so is there *other* geometry with a real trapdoor
in it? There is. It's the humblest geometry imaginable: a grid of dots.

## A grid of dots, and one honest trapdoor

Take a handful of vectors — a *basis* — and form every integer combination of
them. The result is a **lattice**: an endless, perfectly regular constellation
of points. Two facts make this a cryptosystem instead of graph paper:

1. **The same lattice has many bases.** A short, nearly-perpendicular basis
   describes the constellation the way you'd want to — with it, questions like
   "which lattice point is closest to here?" are easy. A long, skewed,
   pathological basis describes the *exact same* points, but now that question
   is famously, provably-NP-hard-in-general hard. Same object, two descriptions,
   an asymmetry you can hand out: **the bad basis is your public key, the good
   basis is your private key.**

2. **The hardness survives quantum computers** (as far as anyone can tell).
   Shor's algorithm eats factoring and discrete logs — RSA and Ed25519 both —
   but nobody has made it eat "find the short vector in 1,280 dimensions."
   That's why NIST's post-quantum signature standard is a lattice scheme.

The dimensions deserve a moment of respect. This package's lattice doesn't live
in 2D or 3D but in a module of rank 6×5 over a ring of 256-degree polynomials —
in effect **thousands of dimensions**. Intuition about "nearby dots" does not
survive the trip. In that many dimensions, *everything* is a haystack, and the
private key is the only map to the needle.

## ML-DSA in one scene

The scheme (FIPS 204, née Dilithium, standardized 2024) is a
**Fiat–Shamir with aborts** protocol — a zero-knowledge identification scheme
flattened into a signature by using a hash as the interrogator:

1. **Commit.** The signer picks a fresh random mask `y` and announces the
   *rough shape* (the high bits `w1`) of `A·y` — a lattice point smeared under
   a blanket.
2. **Challenge.** The message and the commitment are hashed into `c`: a sparse
   little polynomial with exactly 49 coefficients of ±1.
3. **Respond.** The signer answers `z = y + c·s1` — the mask *plus a
   challenge-flavored pinch of the secret*.
4. **Abort, maybe.** Here's the signature-move of the whole scheme: if `z`
   strays anywhere near a range boundary — where its distribution would start
   to *whisper about the secret* — the signer tears the attempt up and starts
   over with a fresh mask. No leak, no signature, try again. On average it
   takes about four tries. Paranoia as a control-flow primitive.

The verifier recomputes the committed shape from public data alone
(`A·z − c·t1·2^d`), patches the rounding scars with a 61-byte **hint** the
signer enclosed, and checks the hash matches. The secret never surfaces; the
abort loop guarantees even its *shadow* never does.

## What it costs

Post-quantum security is not free — it's measured in bytes:

|             | Ed25519 | ML-DSA-65 (this package) |
|-------------|---------|--------------------------|
| public key  | 32 B    | 1,952 B                  |
| private key | 64 B    | 4,032 B                  |
| signature   | 64 B    | 3,309 B                  |
| security    | ~128-bit classical, **0-bit vs Shor** | NIST category 3, quantum-resistant |

Sixty times the bytes to survive an adversary that may not exist for decades.
Whether that trade is worth it today is a judgment call; that it will be worth
it *eventually* is the consensus of every standards body currently in print.

## What this package is — and is loudly not

This is a **complete, conformant, educational** ML-DSA-65: pure Go, standard
library only, cross-checked byte-for-byte against Cloudflare CIRCL (same seed →
identical keys, identical deterministic signatures). It is written to be *read*
— plain arithmetic instead of Montgomery tricks, twiddle factors derived at
init instead of pasted as tables, names that follow FIPS 204.

It is **not hardened**. No constant-time discipline, no side-channel audit, no
FIPS validation. Study it, prototype against it, step through it with a
debugger and finally understand what an NTT does. But when a signature guards
something that matters, use an audited implementation — `crypto/mldsa` when the
Go standard library ships it, or CIRCL today. The math here is the real thing;
the engineering around the math is deliberately the readable version, not the
armored one.

---

A Möbius strip has one side, one edge, and no secrets. A lattice has more
dimensions than you have atoms in your forearm, and exactly one good map.
Sign accordingly.

## Read next

* [Architecture](architecture.md) — how the code maps onto FIPS 204, file by file.
* [readme](../README.md) — API, sizes, benchmarks, and the fine print.
