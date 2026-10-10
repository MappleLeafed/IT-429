"""
Measure p, the rate at which a face bit flips between two captures of the same person.

Section 6's feasibility condition is H2(p) < h. The entropy rate h needs a corpus and is
out of reach here, but p does not: it is a within-person quantity, and two captures of
one face measure it. Everything else in that analysis sweeps p over an assumed range;
this replaces the assumption for whichever faces are available.

WHAT IT RECORDS. Flip counts and nothing else. No image, no embedding and no bit vector
is written to disk, and the enrolment template lives only in memory for the length of
one run, so a run is self-contained and an impostor probe needs the other person present
rather than a stored template.

HOW TO RUN IT, AND WHY THE PROTOCOL MATTERS. A real re-capture happens later, in other
light, with the head held differently. Ten frames grabbed back to back measure the
camera's noise floor, not that -- p will come out near zero and the number will be worse
than useless, because it will look like good news. So:

    * leave real time between the probes, minutes rather than seconds;
    * get up and sit back down between them;
    * change something each time -- move the lamp, face the window, take the glasses off;
    * if you can, run it again tomorrow and let the numbers pool.

The run prints how far apart the probes were, so a run that was too quick is visible
afterwards rather than silently averaged in.

    python eval/face_bits.py --subject S1 --probes 4
    python eval/face_bits.py --subject S1 --probes 2 --impostor   # someone else sits down
    python eval/face_bits.py --report                             # pool everything so far

DEPENDENCIES. numpy and opencv, nothing else. In particular not galois, numba or scipy:
a machine with a webcam is exactly the kind that has a half-built scientific stack, and
nothing here needs a BCH decoder. If opencv itself fails to import, that is the only
thing worth fixing to run this.
"""

import argparse
import json
import math
import os
import sys
import time

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "core"))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bench"))

from common import RESULTS_DIR, bch_family  # noqa: E402
from config import FACE_BCH_K, FACE_BITS, FACE_ENROL_FRAMES, FACE_LOGIN_FRAMES  # noqa: E402

# How many flipped bits the configured code tolerates, worked out from its cyclotomic
# cosets rather than by building a decoder. Importing crypto_utils.face_code_capacity
# would pull in galois, and through it numba and scipy, which this script does not need
# and which are the likeliest thing to be broken on a machine that has a webcam.
CAPACITY = next(t for t, k in bch_family(FACE_BITS) if k == FACE_BCH_K)

STORE = os.path.join(RESULTS_DIR, "face_bits.json")


def flips(enrolled, probe):
    """How many of the enrolled bits changed. The positions are fixed at enrolment."""
    positions = np.argsort(-np.abs(enrolled))[:FACE_BITS]
    return int(np.sum((enrolled[positions] > 0) != (probe[positions] > 0)))


def load():
    if os.path.exists(STORE):
        with open(STORE) as f:
            return json.load(f)
    return {"probes": []}


def save(data):
    with open(STORE, "w", newline="\n") as f:
        json.dump(data, f, indent=2)


def capture(n_frames, camera, simulate, seed, jitter=None):
    """
    A template from the camera, or a simulated one when there is no camera to hand.

    `seed` picks the identity and `jitter` the re-scan, so a simulated probe is the same
    face captured again rather than a different person. The simulated path exists to
    exercise the arithmetic; it says nothing about a real face, and report() says so.
    """
    if simulate:
        from biometric_sim import add_rescan_noise, generate_face_embedding

        emb = generate_face_embedding(seed)
        if jitter is None:
            return emb - np.mean(emb)
        return add_rescan_noise(emb, noise_std=0.02, seed=jitter) - np.mean(emb)
    import biometric_camera

    return biometric_camera.template(biometric_camera.capture_from_webcam(n_frames, camera))


def collect(args):
    if not args.simulate:
        import biometric_camera

        print("Loading the face models...")
        biometric_camera._load()  # the detector and recogniser only, not the decoder

    input(f"\nEnrolment. Look at the camera and press Enter ({FACE_ENROL_FRAMES} frames): ")
    enrolled = capture(FACE_ENROL_FRAMES, args.camera, args.simulate, args.seed)
    t0 = time.time()
    print(f"  enrolled on {FACE_BITS} bits")

    data = load()
    kind = "impostor" if args.impostor else "genuine"
    for i in range(args.probes):
        who = "someone else" if args.impostor else "you"
        input(
            f"\nProbe {i + 1}/{args.probes} ({kind}). Move, change the light, then {who} "
            f"sit down and press Enter: "
        )
        probe = capture(
            FACE_LOGIN_FRAMES,
            args.camera,
            args.simulate,
            args.seed + (500 if args.impostor else 0),
            jitter=1000 + i,
        )
        n = flips(enrolled, probe)
        gap = time.time() - t0
        data["probes"].append(
            {
                "subject": args.subject,
                "kind": kind,
                "flips": n,
                "bits": FACE_BITS,
                "seconds_after_enrolment": round(gap, 1),
                "simulated": bool(args.simulate),
            }
        )
        verdict = "within" if n <= CAPACITY else "beyond"
        print(
            f"  {n}/{FACE_BITS} bits changed  ({n / FACE_BITS:.3f})  -- {verdict} the "
            f"code's {CAPACITY}-bit budget, {gap / 60:.1f} min after enrolment"
        )
    save(data)
    print(f"\nWrote {STORE}")


def report():
    data = load()
    rows = data["probes"]
    if not rows:
        print("Nothing recorded yet. Run a capture first.")
        return
    real = [r for r in rows if not r["simulated"]]
    if real:
        rows = real
    else:
        print("WARNING: only simulated probes recorded. These measure nothing about a face.\n")

    gen = [r for r in rows if r["kind"] == "genuine"]
    imp = [r for r in rows if r["kind"] == "impostor"]
    subjects = sorted({r["subject"] for r in rows})
    t = CAPACITY

    print(f"{len(gen)} genuine probes over {len(subjects)} subject(s), {len(imp)} impostor")
    if gen:
        fl = [r["flips"] for r in gen]
        p = sum(fl) / (len(fl) * FACE_BITS)
        gaps = [r["seconds_after_enrolment"] / 60 for r in gen]
        print(f"\n  flips per probe: {sorted(fl)}")
        print(f"  measured p = {p:.4f}   ({sum(fl)} flips over {len(fl)} x {FACE_BITS} bits)")
        print(f"  probes taken {min(gaps):.1f} to {max(gaps):.1f} minutes after enrolment")
        if max(gaps) < 2:
            print(
                "  WARNING: every probe was within two minutes of enrolment. This is the "
                "camera's\n           noise floor, not a re-capture rate. Do not publish it."
            )
        rejected = sum(1 for f in fl if f > t)
        print(f"  false rejects at the configured t = {t}: {rejected}/{len(fl)}")
        h2 = -p * math.log2(p) - (1 - p) * math.log2(1 - p) if 0 < p < 1 else 0.0
        print(f"\n  H2(p) = {h2:.3f}, so Section 6's condition needs h > {h2:.3f}")
        print("  (bench/key_entropy.py measures h on a synthetic population; a real h needs a corpus)")
    if imp:
        fl = [r["flips"] for r in imp]
        print(
            f"\n  impostor flips: {sorted(fl)}  (expect near {FACE_BITS // 2}; "
            f"{sum(1 for f in fl if f <= t)}/{len(fl)} would have been accepted)"
        )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--subject", default="S1", help="an anonymous label, not a name")
    ap.add_argument("--probes", type=int, default=4)
    ap.add_argument("--impostor", action="store_true", help="the probes are a different person")
    ap.add_argument("--camera", type=int, default=0)
    ap.add_argument("--report", action="store_true", help="pool everything recorded so far")
    ap.add_argument("--simulate", action="store_true", help="no camera; for testing the script")
    ap.add_argument("--seed", type=int, default=1)
    args = ap.parse_args()
    if args.report:
        report()
    else:
        collect(args)
        print()
        report()


if __name__ == "__main__":
    main()
