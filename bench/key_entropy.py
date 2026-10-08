"""
What lb actually is: the entropy of the biometric key r_i, and what it does to Theorem 1.

Theorem 1 bounds the adversary's advantage with a term q_s / (2^(lb-1) |D|), where lb is
the bit length of the biometric key r_i and |D| is the password dictionary. The paper
leaves lb abstract. It is load-bearing: the device stores

    HRID_i = RID_i XOR h(ID_i || PW_i || r_i)
    HD1    = D1    XOR h(ID_i || PW_i || r_i)
    UG_i   = h(RID_i || D1 || PW_i || r_i || avt_i)

so an adversary who reads the device off-line guesses (PW_i, r_i), derives RID_i and D1
from the first two values and checks the guess against UG_i. 2^lb |D| is the whole of the
work. lb is not the length of the digest r_i is carried in -- it is the entropy of what
goes into it.

In a fuzzy commitment, which is how a face modality has to be handled (two captures of
one face differ in every dimension, so byte-level Reed-Solomon does not apply), the
enrolment is

    bits   = sign of the FACE_BITS most reliable embedding dimensions
    c      = ENC(m), m uniform over 2^k           (k = code dimension)
    sigma  = bits XOR c                           (public helper data)
    r_i    = h(c)

and r_i therefore takes at most 2^k values whatever the biometric contributes: lb = k,
exactly. An adversary holding sigma_i does not even guess r_i, it enumerates m.

That is the finding this script quantifies. A face needs a lot of error tolerance -- the
configuration in src/core/config.py is BCH(63, 16), which corrects t = 11 flipped bits of
63 -- and over BCH(63, k) tolerance buys itself with code dimension. Raising t lowers k,
and k is lb. The two cannot be chosen independently.

It also measures the fix, which costs nothing: derive the key from the enrolled bits that
Rep recovers exactly, r_i = h(bits || salt) with a public per-enrolment salt, rather than
from the codeword. lb is then the min-entropy of the biometric bits, bounded by n = 63
rather than by k = 16, which is what a fuzzy extractor is supposed to deliver, and the
salt keeps the one property the codeword derivation did give -- two enrolments of the
same face yield unrelated keys. No extra message, no extra round, one extra hash input.
src/core/crypto_utils.py implements this form; the measurement below covers both.

Usage: python bench/key_entropy.py [--trials 400] [--faces 2000]
"""

import argparse
import math
import os
import sys

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "core"))

import galois

from biometric_sim import generate_face_embedding
from common import machine_info, save_json
from config import FACE_BCH_K, FACE_BITS
from crypto_utils import FE_K, h

# The BCH codes of length 63 that exist, in order of error tolerance.
BCH_63 = [1, 7, 10, 16, 18, 24, 30, 36, 39, 45, 51, 57]

# Per-bit flip probability between enrolment and a later capture. A real figure for this
# has to be measured on a face corpus; the sweep brackets the plausible range and the
# simulated population below supplies one point inside it.
FLIP_RATES = [0.02, 0.05, 0.08, 0.10, 0.12, 0.15, 0.20, 0.25]

PASSWORD_DICTS = {"10^6": 10**6, "10^8": 10**8}

# A candidate (PW_i, r_i) is checked with two hashes; 10^9 SHA-256/s is one commodity GPU.
HASHES_PER_CANDIDATE = 2
HASH_RATE = 10**9


def human_time(seconds):
    for unit, size in (("y", 31557600), ("d", 86400), ("h", 3600), ("min", 60)):
        if seconds >= size:
            return f"{seconds / size:.3g} {unit}"
    return f"{seconds:.3g} s"


def frr_exact(n, t, p):
    """P(more than t of n bits flip) for independent flips: the false reject rate."""
    tail = 0.0
    for e in range(t + 1, n + 1):
        tail += math.comb(n, e) * p**e * (1 - p) ** (n - e)
    return tail


def code_table():
    """For every BCH(63, k): tolerance t, lb under the published derivation, and FRR."""
    rows = []
    for k in BCH_63:
        code = galois.BCH(FACE_BITS, k)
        row = {"k": k, "t": int(code.t), "rate": k / FACE_BITS, "lb_codeword": k}
        for p in FLIP_RATES:
            row[f"frr_p{p}"] = frr_exact(FACE_BITS, int(code.t), p)
        rows.append(row)
    return rows


def verify_lb_empirically(k, trials):
    """
    Confirms the two derivations on the real code: h(codeword) takes at most 2^k values,
    h(recovered bits) reproduces the enrolled bits exactly.
    """
    code = galois.BCH(FACE_BITS, k)
    GF = code.field
    rng = np.random.default_rng(20261008)
    codeword_keys, bit_keys, reproduced = set(), set(), 0

    for _ in range(trials):
        bits = GF(rng.integers(0, 2, FACE_BITS, dtype=np.uint8))
        m = GF(rng.integers(0, 2, k, dtype=np.uint8))
        c = code.encode(m)
        sketch = bits + c

        # a later capture: flip t bits, the most the code tolerates
        noisy = np.array(bits).copy()
        flip = rng.choice(FACE_BITS, int(code.t), replace=False)
        noisy[flip] ^= 1
        noisy_cw = GF(noisy) + sketch
        m_rec, n_err = code.decode(noisy_cw, errors=True)
        if n_err < 0:
            continue
        c_rec = code.encode(m_rec)

        codeword_keys.add(h(np.packbits(np.asarray(c_rec)).tobytes()))
        bits_rec = sketch + c_rec  # the enrolled bits, exactly
        bit_keys.add(h(np.packbits(np.asarray(bits_rec)).tobytes()))
        if np.array_equal(np.asarray(bits_rec), np.asarray(bits)):
            reproduced += 1

    return {
        "trials": trials,
        "distinct_codeword_keys": len(codeword_keys),
        "distinct_bit_keys": len(bit_keys),
        "codeword_key_space": 2**k,
        "bit_key_space": 2**FACE_BITS,
        "enrolled_bits_reproduced": reproduced,
    }


def bit_min_entropy(n_faces, n_bits):
    """
    Min-entropy of the n_bits sign bits the extractor keeps, over a population of
    embeddings. Reported per bit and summed; the sum is an upper bound on lb for the
    fixed derivation, and an over-estimate to the extent the bits are correlated.

    The population here is biometric_sim's synthetic embeddings, so the number below is a
    demonstration of the measurement, not a figure for a real face corpus.
    """
    rows = []
    for i in range(n_faces):
        emb = generate_face_embedding(i)
        template = emb - np.mean(emb)
        positions = np.argsort(-np.abs(template))[:n_bits]
        rows.append((template[positions] > 0).astype(np.uint8))
    bits = np.array(rows)
    p1 = bits.mean(axis=0)
    per_bit = -np.log2(np.maximum(np.maximum(p1, 1 - p1), 1e-12))
    # unique patterns seen, as a second, correlation-aware (but sample-limited) view
    patterns = len({row.tobytes() for row in bits})
    return {
        "faces": n_faces,
        "bits_kept": n_bits,
        "min_entropy_sum_bits": float(per_bit.sum()),
        "min_entropy_mean_per_bit": float(per_bit.mean()),
        "distinct_patterns": patterns,
        "note": "synthetic population (biometric_sim); method demonstration, not a corpus figure",
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=400)
    ap.add_argument("--faces", type=int, default=2000)
    args = ap.parse_args()

    print(f"Configured face extractor: BCH({FACE_BITS}, {FACE_BCH_K})")
    table = code_table()
    configured = next(r for r in table if r["k"] == FACE_BCH_K)
    print(f"  corrects t = {configured['t']} of {FACE_BITS} bits, code rate {configured['rate']:.3f}")
    print(f"  lb under the published derivation r_i = h(c): {configured['lb_codeword']} bits")
    print(f"  Reed-Solomon path (simulated biometric, FE_K = {FE_K} bytes): {FE_K * 8} bits")

    print("\nError tolerance against key entropy over the BCH(63, k) family")
    print(f"  {'k':>3} {'t':>3} {'lb':>4}   " + "  ".join(f"FRR@p={p:<4}" for p in FLIP_RATES[:5]))
    for r in table:
        cells = "  ".join(f"{r[f'frr_p{p}']:>9.2e}" for p in FLIP_RATES[:5])
        mark = "  <- configured" if r["k"] == FACE_BCH_K else ""
        print(f"  {r['k']:>3} {r['t']:>3} {r['lb_codeword']:>4}   {cells}{mark}")

    print("\nOff-line guessing against the stored (HRID_i, HD1, UG_i): Theorem 1's 2^lb |D|")
    print("  Each candidate (PW_i, r_i) costs two hashes: derive RID_i and D1, then check UG_i.")
    print(f"  {'lb':>4} {'|D|':>6} {'search space':>14} {'at 10^9 h/s':>14}")
    guesses = []
    for name, size in PASSWORD_DICTS.items():
        for k in (FACE_BCH_K, 24, 36, 63):
            total = 2**k * size
            seconds = total * HASHES_PER_CANDIDATE / HASH_RATE
            guesses.append({"lb": k, "dict": name, "log2_space": math.log2(total), "seconds": seconds})
            print(f"  {k:>4} {name:>6} {'2^' + f'{math.log2(total):.1f}':>14} {human_time(seconds):>14}")
    print("  For comparison, a reader taking r_i at the length it is carried in, 256 bits,")
    print(f"  would read the same term as a search space of 2^{math.log2(2**256 * 10**6):.0f}.")

    print(f"\nVerifying both derivations on the real BCH({FACE_BITS}, {FACE_BCH_K}) decoder")
    ver = verify_lb_empirically(FACE_BCH_K, args.trials)
    print(
        f"  r_i = h(c):             {ver['distinct_codeword_keys']} distinct keys in "
        f"{ver['trials']} enrolments, out of a space of 2^{FACE_BCH_K}"
    )
    print(
        f"  r_i = h(bits || salt):  {ver['distinct_bit_keys']} distinct keys, out of a space of "
        f"2^{FACE_BITS}; enrolled bits reproduced exactly in "
        f"{ver['enrolled_bits_reproduced']}/{ver['trials']} cases at the full t-bit flip budget"
    )

    ent = bit_min_entropy(args.faces, FACE_BITS)
    print(f"\nMin-entropy of the {FACE_BITS} kept bits over {args.faces} embeddings")
    print(
        f"  sum {ent['min_entropy_sum_bits']:.1f} bits "
        f"({ent['min_entropy_mean_per_bit']:.3f} per bit), "
        f"{ent['distinct_patterns']} distinct patterns"
    )
    print(f"  {ent['note']}")

    out = save_json(
        "key_entropy.json",
        {
            "machine": machine_info(),
            "face_bits": FACE_BITS,
            "configured_k": FACE_BCH_K,
            "rs_lb_bits": FE_K * 8,
            "flip_rates": FLIP_RATES,
            "code_table": table,
            "verification": ver,
            "bit_entropy": ent,
            "password_dicts": PASSWORD_DICTS,
            "offline_guessing": guesses,
        },
    )
    print(f"\nWrote {out}")


if __name__ == "__main__":
    main()
