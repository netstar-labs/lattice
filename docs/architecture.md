# lattice — Architecture

How the code maps onto NIST FIPS 204 (ML-DSA), file by file. The package
implements exactly one parameter set — **ML-DSA-65**, security category 3, the
set NIST recommends for general use — so every constant is concrete and every
code path is exercised.

## Design stance

Two implementations of ML-DSA can be byte-identical on the wire and read
completely differently. This one optimizes for *reading against the spec*:

* **Plain arithmetic, not Montgomery form.** Coefficients live fully reduced
  in `[0, q)`; products go through `int64` (a product of two 23-bit values
  fits with room to spare) and reduce with one `%`. Production
  implementations carry values in Montgomery representation and reduce
  lazily — faster, and much harder to line up with the standard's pseudocode.
* **Derived constants, not pasted tables.** The 256 NTT twiddle factors are
  computed at init from their definition (`ζ^brv(k)` for ζ = 1753); the
  inverse scale factor comes from Fermat. Nothing to mistype, and the
  derivation *is* the documentation.
* **Spec names.** `gamma1`, `gamma2`, `tau`, `omega`, `power2Round`,
  `decompose`, `makeHint`, `useHint`, `sampleInBall` — the FIPS 204 text and
  this code use the same vocabulary.

## File map

| File | FIPS 204 | Contents |
|------|----------|----------|
| `params.go` | Table 1 | The ML-DSA-65 constants and the derived packed sizes (1952 / 4032 / 3309 bytes). |
| `field.go` | §7.4, Alg. 35–40 | Mod-q arithmetic, centered reduction, `power2Round`, `decompose`, high/low bits, `makeHint`/`useHint`. |
| `ntt.go` | §7.5, Alg. 41–42 | The number-theoretic transform: Cooley–Tukey forward, Gentleman–Sande inverse, twiddles derived at init. |
| `poly.go` | §6 | `poly` (256 coefficients), `vecL`/`vecK` module vectors, the matrix product `Â∘ŷ`, norm checks. |
| `sample.go` | §7.3, Alg. 29–34 | The four SHAKE-driven samplers: `expandA`, `expandS`, `expandMask`, `sampleInBall`. |
| `pack.go` | §7.1, Alg. 16–21 | One generic LSB-first bit codec at five widths (4/10/13/20 bits), plus the strict canonical hint codec. |
| `lattice.go` | §5–6, Alg. 1–8 | Keys, `NewKeyFromSeed`, hedged/deterministic `Sign`, `Verify`, parse/serialize. |

## The signing loop (Fiat–Shamir with aborts)

`sign` is a literal transcription of Algorithm 7's rejection loop. Each pass:

```
y  ← ExpandMask(ρ″, κ)            fresh mask, κ += ℓ each retry
w  = A·y                          commitment
c̃  = H(μ ‖ w1Encode(HighBits(w))) challenge hash
c  = SampleInBall(c̃)              sparse ±1 challenge
z  = y + c·s1                     response
abort if ‖z‖∞          ≥ γ1 − β   z would lean toward s1
abort if ‖LowBits(w − c·s2)‖∞ ≥ γ2 − β   w1 would not survive reconstruction
abort if ‖c·t0‖∞       ≥ γ2       hint could not correct the offset
abort if popcount(hint) > ω       hint would not fit its encoding
```

Each abort exists to keep a specific value's distribution independent of the
secret; together they make the emitted `(c̃, z, h)` simulatable — the
zero-knowledge property, enforced by retry. Expected passes for ML-DSA-65: ~4.

## The one clever byte-saving trick: hints

The public key drops the low 13 bits of `t` (that's `Power2Round`; it saves
2.4 KB of public key). The verifier therefore computes `A·z − c·t1·2^d`, which
differs from the signer's `w − c·s2` by exactly `c·t0` — a small unknown
offset. The **hint** vector marks the ≤ 55 coefficients where that offset
happens to push a value across a rounding boundary; everywhere else rounding
absorbs it. `useHint` applies the ±1 carry at the marked positions and
recovers `w1` exactly (FIPS 204 Lemma 1 — property-tested here across 500k
random inputs plus the boundary sweep).

The hint encoding is strictly canonical on decode — monotone counts, strictly
increasing positions, zeroed slack — so each hint has exactly one valid byte
string, closing a signature-malleability gap.

## Verification of this implementation

* **Property tests** pin the math: `invNTT(NTT(a)) = a`; NTT-domain pointwise
  multiplication equals schoolbook negacyclic convolution (this single test
  pins the twiddle table, the transform direction, and the full-splitting
  claim); the hint lemma; every codec round-trips; `power2Round`/`decompose`
  reconstruct and stay in range at the wrap boundaries.
* **Cross-implementation check**: for a battery of seeds, key bytes and
  deterministic signature bytes are **identical** to Cloudflare CIRCL's
  ML-DSA-65, and signatures cross-verify in both directions. Conformance to
  FIPS 204 final, established without vendoring a dependency (the check lives
  outside the module).
* `go test -race` clean; zero third-party dependencies (`crypto/sha3` is the
  standard library as of Go 1.24).

## Deliberate non-goals

* **Constant-time execution.** Branches and array indices depend on secrets
  in several places (rejection sampling does so by design; plain `%`
  reduction is variable-time on some CPUs). A hardened implementation
  structures all of this differently.
* **The other parameter sets** (ML-DSA-44, ML-DSA-87): the machinery is
  identical with different constants; adding them would triple the constant
  surface for no additional insight.
* **Pre-hash variants (HashML-DSA)** and ACVP test harness integration.
* **Performance.** ~242µs keygen / ~385µs sign / ~61µs verify (Apple M2 Pro)
  is entirely usable and entirely beside the point.
