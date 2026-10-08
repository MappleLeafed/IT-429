# Findings, with the number and where it comes from

Every figure below is produced by a script in `bench/`. Nothing here is transcribed by
hand. To regenerate the whole set:

```
python bench/scalability.py --label laptop
python bench/key_entropy.py
python bench/avatar_commitment.py
python bench/masking.py
python bench/attacks.py
python bench/plots_findings.py --label laptop
python bench/tables.py --label laptop
```

Results land in `bench/results/`, and `tables.py` copies the tables and figures into
`paper/tables/` and `paper/figures/`.

---

## Finding 1 — login cost is linear in the number of registered users

`bench/scalability.py` → `tbl_scalability`, `fig7`

MSG1 is `{MS1, MS2, T1}` and carries no identifier, so the server unmasks MS1 and
recomputes MS2 against every registered `(RID_i, D1)` until one matches
(`find_login_record` in `src/core/server.py`). Table V of the paper charges a constant
`6Th = 0.0222 ms`; that is the cost of one trial.

| | at N = 10 000 | vs. the paper's constant |
|---|---|---|
| match found first | 0.012 ms | 0.6x |
| genuine, average position | 45.5 ms | 2049x |
| genuine, worst position | 91.6 ms | 4126x |
| **forged login, no credential** | **90.5 ms** | **4075x** |
| pseudonym-indexed variant | 0.012 ms | 0.6x |

Fit on the forged case: `8.88 us x N`, R² = 0.99992.

The forged case is the one that matters. A genuine login exits early on average halfway
through; a forged MS2 never matches, so it always pays the full scan, and it needs no
credential of any kind. Two hashes per record — the 16-bit length field inside MS1
rejects almost every record before the third — so in the paper's own Table IV server
timing (`Th = 0.0037 ms`) a forged login at N = 10 000 costs **74 ms**, i.e. 3333x the
accounted cost, on the paper's numbers rather than ours.

**Fix (implemented in the bench, measured):** a pseudonym-indexed MSG1. Registration
also issues `P_i^(0) = h(RID_i || D1 || 0)` and the server keeps `P -> record`. Login
sends `{P_i^(k), MS1, MS2, T1}`; the server resolves the record in one hash-table lookup
and then performs exactly the paper's 6Th. After a successful run both sides ratchet
`P_i^(k+1) = h(P_i^(k) || SK)`, and the server keeps the current and next pseudonym so a
lost MSG2 does not desynchronise them. `P` is a fresh pseudorandom value each session, so
it is no more linkable than MS1 or MS2 already are. Cost: +160 bits on the user side of
Table VI (608 → 768), nothing else. Measured: flat in N, and a forged login becomes one
failed lookup (0.0003 ms).

## Finding 2 — `lb` in Theorem 1 is the code dimension, and it is 16 bits

`bench/key_entropy.py` → `tbl_key_entropy`, `fig8`

Theorem 1 bounds the advantage with `q_s / (2^(lb-1)|D|)` and says `lb` is the bit length
of the biometric key `r_i`. It is load-bearing: the device stores
`HRID_i = RID_i ⊕ h(ID_i||PW_i||r_i)`, `HD1`, and `UG_i`, so an adversary with the device
guesses `(PW_i, r_i)`, derives `RID_i` and `D1`, and checks against `UG_i` — two hashes a
candidate, and `2^lb |D|` candidates in all.

A face cannot use a byte-level code, so the extractor is a fuzzy commitment:
`r_i = h(c)` where `c` encodes a random `k`-bit message. That takes at most `2^k` values
however much entropy the face carries, so **`lb = k` exactly** — and an adversary holding
the public helper data enumerates the message, not the key.

`k` cannot simply be raised. Over BCH(63, k):

| k | t (bits corrected) | lb | FRR at p=0.10 | 2^lb·\|D\| with \|D\|=10⁶ | time at 10⁹ h/s |
|---|---|---|---|---|---|
| 10 | 13 | 10 | 3.3e-03 | 2^29.9 | 2.1 seconds |
| **16** | **11** | **16** | **2.1e-02** | **2^35.9** | **2.2 minutes** |
| 24 | 7 | 24 | 2.9e-01 | 2^43.9 | 9.3 hours |
| 36 | 5 | 36 | 6.1e-01 | 2^55.9 | 4.4 years |

BCH(63, 16) — t = 11 of 63 — is what a face needs, and it is what
`src/core/config.py` was already configured at. A reader taking `r_i` at the length it is
carried in (256 bits) would read the same term as a search space of 2^276.

**Fix (implemented in `src/core/crypto_utils.py`, tests pass):** `Rep` recovers the
enrolled bits exactly as `sketch ⊕ c`, so derive `r_i = h(bits || salt)` with a public
per-enrolment salt instead of `h(c)`. `lb` becomes the min-entropy of the biometric,
bounded by n = 63 rather than by k = 16 — 5.85e8 years at the same rate — and the salt
keeps the one property the codeword derivation did give, that two servers enrolling one
face get unrelated keys. Verified on the real decoder: the enrolled bits are reproduced
in 400/400 trials at the full t-bit flip budget. Helper data grows by 16 bytes; no extra
round, no extra message.

## Finding 3 — 64 bits of MS1 and 160 bits of MS3 travel unmasked

`bench/masking.py` → `tbl_masking`, `fig10`

In the paper's own size model (Section VI-C: digest 256 bits, identity or random value
160) `MS1 = (avt_i || x4) ⊕ h(...)` carries 320 bits under a 256-bit digest and
`MS3 = (D2 || x5) ⊕ h(...)` carries 416. Table VI costs both payloads in full, so the
tails are sent.

Recovered from the message bytes with no key material (verified in the script): the whole
of `x5`, and with `avt_i` and `SID_j` public, `D2 = h(avt_i||SID_j||x5)` too — the
server's entire contribution to `SK`. And the low 64 bits of `x4`.

`SK` itself stands: `D1` is 256 bits and never travels unmasked. What is lost is margin,
against exactly the adversary Section V admits — one holding the device's stored data,
and so `D1`. Against that adversary the published construction leaves 96 bits of session
randomness where it intends 160.

**Fix (already in this implementation):** counter-mode expansion
`h(0||·) || h(1||·) || …` to the payload length. +1 hash on each message:
+0.0066 ms user, +0.0037 ms server in the paper's Table IV units. Nothing on the wire.

## Finding 4 — the commitment's tolerance is one parameter serving two opposite needs

`bench/avatar_commitment.py` → `tbl_commitment`, `fig9`

`FI_i = h(Img_i || x3)` is a hash, so the avatar-authentication check has no tolerance:
`Img_i` must be reproduced byte for byte. The appearance quantiser decides both how
precisely an adversary must reconstruct the avatar to pass, and how little a legitimate
re-render may drift before it fails — permanently, since `FI_i` was fixed at registration.

Adversary modelled at its strongest: every discrete feature exact (colours, accessories
are plainly visible in the scene), relative error only on the continuous parameters.

| quantiser | adversary at 1e-4 accepted | re-render at 1e-3 rejected |
|---|---|---|
| 6 bits | 94.2% | 47.8% |
| 10 bits | 34.8% | 100% |
| 12 bits | 1.1% | 100% |
| 16 bits (configured) | 0.0% | 100% |

No resolution in the sweep both rejects an adversary at 1e-4 and accepts a re-render at
1e-3. **Proposed (analysed, not implemented end to end):** give the appearance the
error-tolerant encoding the scheme already gives the biometric, so the two rates can be
set independently.

## Security battery

`bench/attacks.py` → `tbl_attacks`

18 tests against the unmodified Flask application. 15 rejected: replay, expired and
future timestamps, fabricated MSG1, MSG1 built from a known `avt_i`, single-bit tampering
of MS1 and of MS2, mismatched MS1/MS2, altered T1, duplicate avatar registration,
re-registered HID, untagged and wrongly tagged interaction notifications, and a deepfake
against `FI_i`. Three are properties: session keys differ across logins, MSG1 repeats no
field across sessions, and — the one the construction does not provide — an adversary
holding `D1` and a recorded transcript recovers that session's key. Login performs no
ephemeral key agreement, so there is no forward secrecy; adding it would cost 2Tm per
side and 320 bits per message in the paper's own units.

---

# What the submission still needs

Against the six instructions the course gave:

1. **Main contribution and literature gaps highlighted** — the contribution paragraph in
   §1 and the contribution list carry the three numbers. Each Related Work block has to
   end on what it leaves open, so §4–§7 have somewhere to start.
2. **Richer experimental results** — four new experiments beyond the paper's Tables
   IV–IX, all sweeps rather than single points, plus the 18-test battery.
3. **A separate results and achievements section** — §8 Discussion, with a summary table
   of the three fixes against (extra rounds, extra bits, extra Th, what it buys).
4. **Good-quality figures** — four at 200 dpi, consistent palette, each with a caption
   that has to state the takeaway and not just the axes.
5. **Conference reference style** — `splncs04.bst`; `refs.bib` is ready, 14 entries, all
   verified against the publisher or the paper's own reference list.
6. **Low similarity, no AI text** — the prose is unwritten by design. `main.tex` carries
   an outline of what each paragraph must establish and which result backs it, in
   comments; the sentences are yours. Run the similarity check against
   `chen2026avatar` before submitting, since §3 restates its notation.

Still to do before submission:

- `llncs.cls` and `splncs04.bst` from Springer, placed beside `main.tex`.
- Check the current CFP page for the submission deadline and page limit, and the
  template version — do not rely on a date quoted in a chat.
- Decide the venue. The topic list of one of the two names only "Networks Security",
  so check both scopes against the abstract before choosing.
- A face corpus would turn the min-entropy figure in Finding 2 from a method
  demonstration into a deployment number. This is the first thing a reviewer will ask
  about, so say in §5.4 that it is synthetic before they do.
- Author names, affiliation, e-mail, acknowledgements.
