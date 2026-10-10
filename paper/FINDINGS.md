# Findings, with the number and where it comes from

Three of the scheme's headline claims rest on a quantity its analysis leaves free. Fixing
those quantities by building the scheme is what this work does. Every figure below is
produced by a script in `bench/`; nothing here is transcribed by hand.

```
python bench/primitives.py --label laptop      # Table IV on this machine
python bench/scalability.py --label laptop     # Finding 2
python bench/key_entropy.py                    # Finding 3
python bench/masking.py                        # Finding 4
python bench/avatar_commitment.py              # Finding 5
python bench/attacks.py                        # the battery, both versions
python eval/symbolic.py                        # the deduction closure
python bench/claims.py                         # Section V-B coverage
python bench/repaired.py --label laptop        # what the repairs cost
python bench/plots_findings.py --label laptop
python bench/tables.py --label laptop
```

Results land in `bench/results/`; `tables.py` copies tables and figures into `paper/`.

---

## The thesis

The scheme's efficiency comes from performing **no public-key operation during a session**.
Table V charges login `8Th + Tf` on the user side and `6Th` on the server side — zero
elliptic-curve point multiplications, where every one of the five schemes it is compared
against performs three to seven per side. That single choice is the source of its claimed
3–5x advantage, and it is also what makes forward secrecy impossible.

Restoring the property costs what the comparison left out — and the scheme survives it
(see "What the repairs cost" below). The architecture is sound; it is the analysis that
needs correcting.

---

## Finding 1 — perfect forward security does not hold

`bench/attacks.py` → `tbl_attacks`

Section V-6 claims it, Section III positions it as a gap in prior work, and the conclusion
repeats it. The argument given:

> "even if an A acquires all long-term secret values and intercepted communication
> messages, the computation of the session key … still requires knowledge of D1, D2, and
> RID_i. These values are not exposed over the public channel."

D1 and RID_i *are* long-term secret values — fixed at registration, used in every session,
never refreshed. And Section IV-B: **"The SS_j stores {avt_i, RID_i, D1, FI_i, x3}
locally."** In the clear, per user, for the life of the account.

So one scenario-server database breach retroactively yields every past session key:

| step | from | gives |
|---|---|---|
| 1 | MS1 ⊕ `h(RID_i‖D1‖T1)` | `avt_i`, `x4` |
| 2 | MS3 ⊕ `h(avt_i‖D1‖T2)` | `D2`, `x5` |
| 3 | `h(avt_i‖x4‖D2‖x5‖SID_j‖D1)` | **SK** |

The battery executes exactly this, taking only the stored record and a recorded
transcript, and confirms the recovered key against the transcript's own MS4.

The structural form is stronger than the demonstration and needs no experiment: a session
key agreed with no public-key operation cannot survive compromise of the long-term values
it is derived from. Table V proves the absence of that operation.

**Repair R1 — implemented in `src/core/server.py`.** An ephemeral Diffie–Hellman value
*replaces* the per-session nonce rather than being added to it: `x4` becomes the user's
ephemeral point `R_u` and `x5` the server's `R_s`, and the shared secret `Z` enters SK.
The server discards its ephemeral scalar before replying. +2Tm per side; +160 bits on each
of MS1 and MS3, a point being 320 bits in the paper's size model where a nonce is 160.

A request carrying a `P` field takes the repaired path and one without it takes the
published path, so both run on one server and `bench/attacks.py` reports them side by
side. `tests/test_repaired.py` pins the property: the stored record plus the full
transcript no longer yield SK, and the published path next to it still does.

The repair also introduces an obligation the original does not have — the peer point must
be validated before use, or the repair is itself an invalid-curve attack. The server does,
and the battery tests it with an off-curve `R_u`.

## Finding 2 — login cost is linear in the number of registered users

`bench/scalability.py` → `tbl_scalability`, `fig7`

MSG1 is `{MS1, MS2, T1}` and carries no identifier, so the server unmasks MS1 and
recomputes MS2 against every registered `(RID_i, D1)` until one matches. Table V's `6Th`
is the cost of one such trial. Nothing in the message is stable across sessions — T1 is
fresh — so no index is possible; the scan is forced by the design, not by this
implementation.

| at N = 10 000 | | vs. the accounted 0.0222 ms |
|---|---|---|
| match found first | 0.012 ms | 0.5x |
| genuine, average position | 44.9 ms | 2021x |
| **forged login, no credential** | **88.2 ms** | **3971x** |
| pseudonym-indexed (R2) | 0.012 ms | 0.5x |

Fit on the forged case: `8.9 us x N`, R² = 0.9999. Two hashes per record, so in the
paper's own `Th = 0.0037 ms` a forged login at N = 10 000 costs **74 ms** of server
hashing — on their numbers, not ours. A forged MS2 never matches, so it always pays the
full scan, with no credential of any kind: an unauthenticated amplifier that grows with
the user base.

**Repair R2 — implemented.** MSG1 carries a one-time pseudonym the server resolves in a single lookup,
ratcheted `P^(k+1) = h(P^(k) ‖ SK)`, with the current and next pseudonym retained so a lost
MSG2 does not desynchronise them. +1Th per side, +160 bits user to server. Measured flat
in N; a forged login becomes one failed lookup.

## Finding 3 — `lb` in Theorem 1 is bit length where it should be entropy

`bench/key_entropy.py` → `tbl_key_entropy`, `fig8`

Theorem 1 bounds the advantage with `q_s / (2^(lb-1)|D|)` and defines `lb` as "the bit
length of the biometric key r_i". Length is not entropy, and `lb` is load-bearing: the
device stores `HRID_i`, `HD1` and `UG_i`, so an adversary reading it off-line guesses
`(PW_i, r_i)` and checks against `UG_i` at two hashes a candidate. The work is `2^lb |D|`.

A face needs a fuzzy commitment over bits. For a code-offset sketch the standard bound
(Dodis et al.) is `H̃∞(w|s) ≥ H∞(w) − (n−k)`.

**Mind the direction — I had this backwards at first.** That is a *guarantee*, not a
ceiling. It is still the quantity a proof must use, because a security argument can only
rest on entropy it can bound and Theorem 1's `lb` is exactly such a quantity. So what we
bound is the **provable** `lb`, and the paper should say so in those words every time.
The true ceiling is separate and is `k`, since the helper data confines `w` to a coset of
size `2^k`. With `h` the per-bit min-entropy and `p` the bit flip rate:

> **`lb_provable = n·h − (n−k)`, and at most `k`**; positive only if **`H₂(p) < h`**; at
> best about `n(h − H₂(p))` — linear in the bit budget `n`.

What this does *not* claim: that a real face yields no usable key. It claims that a
code-offset construction at these parameters cannot prove that it does.

The configured BCH(63,16) pins down **n−k = 47 bits** of information about `w`, so its
guarantee is vacuous once the face bits carry under **h = 0.746** each — a property of
the code alone, needing no measurement. Measured on the face pipeline, `h = 0.98`, the
most favourable value available, and even then:

| | lb | off-line search, \|D\|=10⁶ | at 10⁹ h/s |
|---|---|---|---|
| **as configured, BCH(63,16)** | **15** | **2^35** | **1.1 minutes** |
| best at n=63, p=0.05 | 17 | 2^37 | 4.4 min |
| n=127 | 34 | 2^54 | 1.4 y |
| n=255 | 86 | 2^106 | 10²² y |
| n=511 | 193 | 2^213 | — |

Sensitivity to the one quantity a face corpus would fix:

| h | 1.00 | 0.95 | 0.90 | 0.85 | 0.80 | 0.75 | 0.70 |
|---|---|---|---|---|---|---|---|
| lb | 16.0 | 12.8 | 9.7 | 6.5 | 3.4 | 0.2 | **0** |

The conclusion gets *stronger* as `h` falls, so the synthetic measurement is the
conservative direction — worth saying before a reviewer does.

**Independent corroboration, and the positioning §2 needs.** Keller, Osadchy and
Dunkelman attack fuzzy commitments over deep face embeddings empirically and unlock
**96.3% of 300 accounts** at 0.1% FAR, then recover the template and reconstruct the
face. They say outright that the min-entropy of biometric data cannot easily be
determined, and so avoid the formal accounting. That is exactly the gap this finding
fills — and their result means our provable figures are, if anything, generous. Cite them
generously; it costs nothing and buys credibility.

**Repair R3.** The lever is the bit budget `n`, not anything inside the protocol: the
extractor's parameters have to be chosen jointly with the embedding. Going from 63 to 511
bits at p = 0.05 takes lb from 15 to 193. The honest constraint is that `n` is bounded by
the embedding (SFace gives 128 dimensions), and taking more bits per dimension lowers `h`;
what must be maximised is `n(h − H₂(p))`, which argues for a higher-dimensional embedding
rather than finer quantisation. Separately, deriving `r_i` from the enrolled bits that Rep
already recovers exactly — salted, so two servers enrolling one face get unrelated keys —
removes the `k`-bit cap; implemented in `src/core/crypto_utils.py`, 400/400 verified on the
real decoder. No login operation, no login traffic, 16 bytes of helper data at rest.

## Finding 4 — 64 bits of MS1 and 160 bits of MS3 travel unmasked

`bench/masking.py`. **In the paper this is §4.6, a subsection of forward secrecy, with no
table and no figure** — the two numbers carry it, and the float space is needed elsewhere.
`fig10` and the mask-coverage data are still produced into `bench/results/` if you want
them.

In the paper's own size model `MS1` carries 320 bits under a 256-bit digest and `MS3`
carries 416; Table VI costs both payloads in full, so the tails are sent. Recovered from
the message bytes with no key material: the whole of `x5`, hence `D2`, hence the server's
entire contribution to SK; and the low 64 bits of `x4`. SK itself stands on `D1`. What is
lost is margin — 96 bits of session randomness where the construction intends 160.

**Repair.** Counter-mode expansion of both masks. +1Th per side, nothing on the wire.

## Finding 5 — the commitment's tolerance is one parameter serving two opposite needs

`bench/avatar_commitment.py`. **Cut from the paper as a section; it survives as one
paragraph of §9.2, named rather than treated.** It is the weakest of the five — the
quantiser is our model rather than the paper's — and the predecessor scheme
(Zhang et al.) has the same exact-match structure, so it is a gap the line of work shares
and deserves its own treatment rather than a cramped section here. The experiment,
`fig9` and the data all stay in the repo.

`FI_i = h(Img_i ‖ x3)` is a hash, so the check is exact-match on `Img_i` — and the paper
specifies `Img_i` only as "the avatar's rendered visual appearance". Whatever map produces
it carries the entire tolerance budget, and the same precision that rejects an adversary's
reconstruction rejects a legitimate re-render, permanently, since `FI_i` was fixed at
registration. Sweeping the quantiser: no resolution both rejects an adversary at 10⁻⁴ and
accepts a re-render at 10⁻³.

This is a specification gap rather than a flaw — frame it that way. **Proposed, not
implemented:** give the appearance the error-tolerant encoding the scheme already gives
the biometric.

## What the repairs cost

`bench/repaired.py` → `tbl_repaired`

In the paper's own Table IV/VI units:

| | user | server | total | bits |
|---|---|---|---|---|
| as published | 21.05 ms | 0.02 ms | 21.08 | 1312 |
| + R1 forward secrecy | 52.25 | 24.22 | 76.48 | 1632 |
| + R2 indexable login | 52.26 | 24.23 | 76.49 | 1792 |
| + R3 mask coverage | 52.27 | 24.23 | **76.50** | **1792** |
| Patwe & Mane [48] | 67.83 | 34.41 | 102.25 | 1504 |
| Kim et al. [14] | 62.49 | 56.71 | 119.21 | 1600 |
| Son et al. [10] | 62.45 | 58.61 | 121.07 | 1856 |
| Ryu et al. [12] | 62.60 | 60.60 | 123.20 | 1440 |
| Li et al. [11] | 109.23 | 93.10 | 202.33 | 2336 |

**Repaired, the scheme is still 25% cheaper in computation than the next cheapest of the
set**, and moves from first to fourth of six in communication.

All four of the paper's cost dimensions, so nobody can say we reported only the
flattering ones:

| | published | repaired | cheapest other |
|---|---|---|---|
| computation | 21.08 ms | 76.50 ms | 102.25 ms |
| communication | 1312 b | 1792 b | 1440 b (Ryu) |
| energy, E1 / E2 / E3 | 22.70 / 11.94 / 33.68 mJ | 56.34 / 29.63 / 83.63 mJ | 67.32 / 35.41 / 99.92 mJ |
| memory, total | 3008 b | 3648 b | 2944 b (Son) |

It wins on computation and energy and **loses on storage** — repaired, it is the most
memory-hungry of the set. State that. That is the result to lead
with: the design survives the repairs.

And measured rather than projected, it is better than that. Both paths timed in one
process on this machine:

| | user | server | total |
|---|---|---|---|
| published | 0.0153 ms | 0.0153 ms | 0.0306 ms |
| repaired | 0.1401 ms | 0.1504 ms | 0.2905 ms |

**The repair costs 260 microseconds a login here, against
55 ms projected from the paper's Table IV — a factor of
213.** The whole gap is one primitive: Table IV puts a point
multiplication at 15.6 ms on the user device and 12.1 ms on the server, where a
standard library does it in 0.0586 ms — even a textbook double-and-add in Python
manages 6.05 ms. The case for leaving public-key operations out of the session rests on
that figure. State this carefully: not that the published measurements are wrong, but that
the trade-off they imply is sensitive to the EC implementation, and with a current library
forward secrecy is close to free.

## Coverage of Section V-B

`bench/claims.py` → `tbl_claims`

Eleven numbered claims. **9 of 11 are upheld**, each against the run that tested
it; the two that are not are claims 4 (offline password guessing) and 6 (perfect forward
security) — the two whose argument turns on a quantity the paper leaves open. Report the
ratio, not just the two: an analysis that checked everything and found two problems reads
very differently from one that found two problems.

Claim 5 is worth a sentence of its own. Resistance to ephemeral secret leakage **holds**,
though not quite for the reason given: the paper says computing SK needs `D2` and `avt_i`
as well as `D1`, but `D2` follows from `x5` and `avt_i` is public. `D1` alone is what
stops the derivation.

## Symbolic analysis

`eval/symbolic.py` → `tbl_symbolic`

Forward secrecy for one recorded session is a closure question over finitely many terms,
not an unbounded verification problem, so the closure is built directly: hashes free and
one-way, masks self-inverse, Diffie–Hellman with the usual rule that two public points do
not give the shared one.

| adversary holds | SK published | SK repaired |
|---|---|---|
| A1 the public channel only | secret | secret |
| A2 + this session's randomness | secret | secret |
| A3 + the record SS_j stores | **recovered** | secret |
| A4 + RID_i, D1 from the device | **recovered** | secret |
| A5 + every long-term value | **recovered** | secret |
| A6 control: long-term *and* ephemeral | **recovered** | **recovered** |

A6 is a control on the analysis itself: an adversary with both must break either
protocol, and the run asserts it does. A checker that proved everything secret would be
saying nothing. Ten further controls cover the deduction rules, including the two cases
easiest to get wrong — a known payload yields the mask key as a *value* without
disclosing its preimage, and unmasking chains from one message to the next.

Honest limits, all in the script's header: the mask is modelled as covering its whole
payload, which is *more* than the real one does (Finding 4) and so favours the published
protocol, which still falls; XOR is modelled with self-inversion only, which loses nothing
because the two masks of a session are keyed differently and both take a timestamp; and
unbounded sessions, injective agreement and the cross-login ratchet are out of scope.

No ProVerif: neither machine could reach a package index to install it. The closure
checker is not a substitute for a general verifier, but for this question it is the right
instrument and it runs.

## Finding 6 — the interaction notification is a presence oracle

`bench/attacks.py`, the probe row. **§4.7 in the paper, one paragraph, no float.**

Section IV-D specifies no format for the notification that starts avatar-to-avatar
authentication — *"U_i notifies the SS_j"* is the whole of it. So as published, any party
can make the server distribute both parties' first-image commitments for any pair of
avatars, and learn from whether that works which avatars are logged in. Avatar names are
public; everyone in the scene reads them. That is a presence oracle over the whole user
base, against Section V-2's anonymity and nontraceability.

Building it taught the sharper half. Authenticating the notification with a tag under the
session key closes the *trigger* — but the obvious check order (initiator's session, then
tag) still leaks the same bit to a caller who has not authenticated:

```
avt_i = Live_Avatar      -> 401  Notification authentication failed
avt_i = Dormant_Avatar   -> 401  Initiator has no active session
```

Verifying the tag first, against a throwaway key when there is no session, makes both
replies identical. Only the order closes it, and no specification shows you that. This is
the paper's method in miniature — cite it that way.

## Why two findings were cut down

Measured at the CCIS text block, the eight tables took **6 pages** and the four figures
**1.4** — 8.7 pages of a 15-page limit before a word of prose, against nine sections that
need roughly 3600 words. After demoting Finding 4 to a subsection, moving Finding 5 to a
paragraph of the discussion, and compressing the attack table to the rows that actually
differ: **six tables at 4 pages, two figures at 0.7**, so 6.0 pages of furniture and about
9 pages for prose. That is the difference between a paper you can write and one you
cannot.

`paper/check_tables.tex` reproduces the measurement. Run it after any change.

## Security battery

32 tests against the unmodified application: every login attack run twice, once against
the published MSG1 and once against the repaired one, on the same server, plus six that
do not depend on the login shape. `tbl_attacks` shows only the three rows where the two
versions differ, with the other 17 summarised — the coverage argument is `tbl_claims`'s
job, and listing all twenty here cost a full page to say "identical" seventeen times.

Rejected under both: replay, expired and future timestamps, fabricated MSG1, MSG1 built
from a known `avt_i`, single-bit tampering of MS1 and of MS2, altered T1, duplicate avatar
registration, re-registered HID, untagged and wrongly tagged interaction notifications, a
deepfake against `FI_i`. Two more hold only on the repaired path, because only it has
them to hold: an off-curve `R_u` is rejected, and an unknown pseudonym fails in one
lookup.

**One row differs, and it is the whole point:** with the record SS_j stores and a recorded
transcript, the published path yields the past session key and the repaired path does not.
`tbl_attacks` puts the two columns side by side.

---

# What is new here, and what is not

Worth being exact about, because the paper has to claim the first and cite the second.

| | new | precedent to cite |
|---|---|---|
| Forward secrecy fails (§4) | the result about this scheme | the reasoning is routine — no public-key operation, no forward secrecy |
| Login cost is Θ(N) (§5) | the result, the measurement, the DoS figure | the problem and the updating-pseudonym remedy are old news in RFID private authentication — cite Burmester et al. |
| Mask coverage (§4.6) | the bit accounting for this scheme | none needed |
| lb is small (§6) | the finite-length instantiation, the measured h, the consequence for Theorem 1 | **the framework is Dodis–Reyzin–Smith's**: n−k loss, and nh(p)−o(n) for random errors. Our n(h−H₂(p)) *is* their asymptotic form |
| The repaired variant (§7) | that it is built, measured, and keeps the efficiency lead | all three fixes are standard technique |
| Tm is 200× off (§7.4) | **probably the most novel single observation** — no precedent found | — |
| Coverage methodology (§8.1) | instantiating a scheme and checking every informal claim by running it | — |

So: **no new cryptography. New results about one published scheme.** That is the
"analysis and improvement" genre, which is standard at this tier — the base paper's own
comparison set is largely made of such papers. Claim the results, credit the techniques,
and the paper is honest and strong. Claim the techniques and a reviewer who knows either
adjacent literature will reject it.

The finite-length point in §6 is worth stating precisely because it is the real
contribution there: at n = 63 the best BCH code reaches **15 bits where the asymptotic
form promises 44**. That gap is exactly what the survey's o(n) term hides, and it is the
difference between a bound that looks comfortable and one that does not.

# Submission

**ANTIC 2026** — deadline **15 October 2026**, IIIT Lucknow, 21–23 December, Springer CCIS
(Scopus, EI, DBLP). Full 12–15+ pages, short under 12, minimum 6. Topics include Networks
Security, Blockchain Technology and IoT, "not limited to". HACER 2026 closed 10 October
and publishes in ACSAR conditionally — ANTIC is the better target on every axis.

Against the six course instructions:

1. **Contribution and gaps** — the thesis paragraph in §1 carries the three numbers.
2. **Richer experiments** — five experiments beyond Tables IV–IX, all sweeps, plus 18 tests.
3. **Separate results section** — §8, with the repair-cost table.
4. **Figures** — four at 200 dpi, consistent palette; captions must state the takeaway.
5. **Reference style** — `splncs04.bst`; `refs.bib` has 14 verified entries.
6. **No AI text** — `main.tex` carries an outline of what each paragraph must establish,
   in comments. **Do not lift the docstrings out of `bench/*.py` into the paper** — they
   are prose and they are not yours. Run the similarity check against the base paper
   before submitting, since §3 restates its notation.

Still to do:

- `llncs.cls` and `splncs04.bst` from Springer, beside `main.tex`.
- A ProVerif or AVISPA model, if you can install one: `eval/symbolic.py` covers the
  secrecy question completely, but a general verifier would also give injective agreement
  over unbounded sessions, which the closure checker cannot.
- An ROR proof sketch for the repaired protocol: which game hops change, and why the
  `lb` term improves.
- Your own version of the paper's Table II with a corrected forward-secrecy row.
- Check whether the compared schemes also require a linear scan. A reviewer who knows
  that literature will check, so say something honest either way.
- Author names, affiliation, e-mail.
