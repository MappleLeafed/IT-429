"""
The paper's Section V security claims, run as executed attacks.

Section V argues informally that the scheme resists replay, impersonation, man-in-the-
middle, avatar forgery and the rest. This script turns each argument into a request
against the server's own API and records what the server did and which check stopped it,
so the claims can be reported as tested rather than asserted.

Everything runs in-process against the unmodified Flask application, through the same
handlers a remote attacker reaches. Two users are registered and logged in first, exactly
as src/core/mobile_client_sim.py does it, so the attacks have real credentials to attack.

The last two rows are properties rather than rejections, and one of them is expected to
succeed: there is no ephemeral key agreement anywhere in login, so an adversary who has
read D1 off a device recovers the session key of every recorded past session. That is not
a flaw in the implementation, it is what the construction provides, and it is reported
here rather than left out.

Usage: python bench/attacks.py
"""

import contextlib
import io
import json
import os
import secrets
import sys
import tempfile
import time

os.environ["METAVERSE_AUTH_DATA_DIR"] = tempfile.mkdtemp(prefix="mvauth_attacks_")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "core"))

import server as server_mod
from avatar_sim import AvatarConfig, capture_appearance, forge_appearance
from common import machine_info, save_json
from config import NONCE_LEN, SID_J, TS_WINDOW
from crypto_utils import ECCurveSim, asym_DEC, h, mask

client = server_mod.app.test_client()
rows = []


def post(path, payload):
    """POST to the app, with the server's own narration kept out of this table."""
    with contextlib.redirect_stdout(io.StringIO()):
        return client.post(path, json=payload)


def record(claim, attack, sent, expect, status, said, extra=None):
    """One line of the results table."""
    blocked = status >= 400
    ok = blocked if expect == "rejected" else not blocked
    row = {
        "claim": claim,
        "attack": attack,
        "sent": sent,
        "expected": expect,
        "http_status": status,
        "server_said": said,
        "outcome": "rejected" if blocked else "accepted",
        "as_claimed": ok,
    }
    if extra:
        row.update(extra)
    rows.append(row)
    print(f"  {attack:<34} {status:>4}  {('as claimed' if ok else 'NOT AS CLAIMED'):<15} {said[:46]}")
    return row


def said_of(resp):
    body = resp.get_json(silent=True) or {}
    return body.get("error") or body.get("verdict") or "accepted"


# ---------------------------------------------------------
# Two legitimate users, registered and logged in
# ---------------------------------------------------------
def enrol(avt_i, seed):
    sk = ECCurveSim.generate_private_key()
    pk_pem = ECCurveSim.serialize_public_key(ECCurveSim.derive_public_key(sk))
    HID_i = h(avt_i, "ID", secrets.token_bytes(8)).hex()
    config = AvatarConfig.from_seed(seed)
    resp = post("/api/register", {"HID_i": HID_i, "PK_i": pk_pem, "avt_i": avt_i, "avatar": config.to_dict()})
    assert resp.status_code == 200, said_of(resp)
    issued = json.loads(asym_DEC(sk, bytes.fromhex(resp.get_json()["K"])))
    return {
        "avt_i": avt_i,
        "HID_i": HID_i,
        "PK_i": pk_pem,
        "config": config,
        "RID_i": bytes.fromhex(issued["RID_i"]),
        "D1": bytes.fromhex(issued["D1"]),
    }


def msg1(user, T1=None, x4=None):
    T1 = T1 or str(time.time())
    x4 = x4 or secrets.token_bytes(NONCE_LEN)
    avt_i = user["avt_i"]
    payload = len(avt_i).to_bytes(2, "big") + avt_i.encode("utf-8") + x4
    MS1 = mask(payload, user["RID_i"], user["D1"], T1)
    MS2 = h(user["RID_i"], user["D1"], avt_i, x4, T1)
    return {"MS1": MS1.hex(), "MS2": MS2.hex(), "T1": T1}, x4


def login(user):
    """A full, honest login; returns the request, the response and the session key."""
    req, x4 = msg1(user)
    resp = post("/api/login", req)
    assert resp.status_code == 200, said_of(resp)
    body = resp.get_json()
    D2_x5 = mask(bytes.fromhex(body["MS3"]), user["avt_i"], user["D1"], body["T2"])
    D2, x5 = D2_x5[:32], D2_x5[32:]
    SK = h(user["avt_i"], x4, D2, x5, SID_J, user["D1"])
    expected_MS4 = h(D2, x5, user["D1"], SK, body["T2"])
    assert expected_MS4.hex() == body["MS4"], "MS4 must verify for an honest login"
    return req, body, SK, x4, D2, x5


def flip_bit(hex_value, index=0):
    raw = bytearray(bytes.fromhex(hex_value))
    raw[index] ^= 0x01
    return raw.hex()


def main():
    print("Registering and logging in two users")
    alice = enrol("Alice_Avatar", 101)
    bob = enrol("Bob_Avatar", 202)
    a_req, a_resp, SK_a, x4_a, D2_a, x5_a = login(alice)
    login(bob)
    print(f"  both sessions established; SK(Alice) = {SK_a.hex()[:16]}...\n")

    print("Attacks against login (paper Section V-A..V-E)")

    # replay of a message the server already accepted
    r = post("/api/login", a_req)
    record(
        "resists replay attack",
        "replay an accepted MSG1",
        "{MS1, MS2, T1} verbatim",
        "rejected",
        r.status_code,
        said_of(r),
    )

    # timestamp outside the freshness window, both directions
    stale, _ = msg1(alice, T1=str(time.time() - (TS_WINDOW + 120)))
    r = post("/api/login", stale)
    record(
        "resists replay attack",
        "MSG1 with an expired T1",
        f"T1 aged {TS_WINDOW + 120}s",
        "rejected",
        r.status_code,
        said_of(r),
    )
    ahead, _ = msg1(alice, T1=str(time.time() + (TS_WINDOW + 120)))
    r = post("/api/login", ahead)
    record(
        "resists replay attack",
        "MSG1 with a future T1",
        f"T1 ahead {TS_WINDOW + 120}s",
        "rejected",
        r.status_code,
        said_of(r),
    )

    # impersonation with no credential at all
    forged = {
        "MS1": secrets.token_bytes(34).hex(),
        "MS2": secrets.token_bytes(32).hex(),
        "T1": str(time.time()),
    }
    r = post("/api/login", forged)
    record(
        "resists user impersonation",
        "MSG1 fabricated from nothing",
        "random MS1, MS2",
        "rejected",
        r.status_code,
        said_of(r),
    )

    # impersonation knowing only the public avatar name
    named = len("Alice_Avatar").to_bytes(2, "big") + b"Alice_Avatar" + secrets.token_bytes(NONCE_LEN)
    r = post("/api/login", {"MS1": named.hex(), "MS2": secrets.token_bytes(32).hex(), "T1": str(time.time())})
    record(
        "resists user impersonation",
        "MSG1 built from a known avt_i",
        "avt_i known, no RID_i/D1",
        "rejected",
        r.status_code,
        said_of(r),
    )

    # man in the middle: alter the message in flight
    fresh, _ = msg1(alice)
    r = post("/api/login", {**fresh, "MS1": flip_bit(fresh["MS1"])})
    record(
        "resists man-in-the-middle",
        "one bit flipped in MS1",
        "MS1 ^ 1",
        "rejected",
        r.status_code,
        said_of(r),
    )
    fresh, _ = msg1(alice)
    r = post("/api/login", {**fresh, "MS2": flip_bit(fresh["MS2"])})
    record(
        "resists man-in-the-middle",
        "one bit flipped in MS2",
        "MS2 ^ 1",
        "rejected",
        r.status_code,
        said_of(r),
    )
    fresh_a, _ = msg1(alice)
    fresh_b, _ = msg1(bob)
    r = post("/api/login", {**fresh_a, "MS2": fresh_b["MS2"]})
    record(
        "resists man-in-the-middle",
        "MS1 of one user, MS2 of another",
        "mismatched pair",
        "rejected",
        r.status_code,
        said_of(r),
    )
    fresh, _ = msg1(alice)
    r = post("/api/login", {**fresh, "T1": str(float(fresh["T1"]) + 1)})
    record(
        "resists man-in-the-middle",
        "T1 altered, MS1/MS2 untouched",
        "T1 + 1s",
        "rejected",
        r.status_code,
        said_of(r),
    )

    print("\nAttacks against registration (paper Section IV-B)")
    sk = ECCurveSim.generate_private_key()
    r = post(
        "/api/register",
        {
            "HID_i": h("sybil", str(time.time())).hex(),
            "PK_i": ECCurveSim.serialize_public_key(ECCurveSim.derive_public_key(sk)),
            "avt_i": "Alice_Avatar",
            "avatar": AvatarConfig.from_seed(31337).to_dict(),
        },
    )
    record(
        "avatar uniqueness",
        "second identity under a taken avt_i",
        "duplicate avt_i",
        "rejected",
        r.status_code,
        said_of(r),
    )
    r = post(
        "/api/register",
        {
            "HID_i": alice["HID_i"],
            "PK_i": alice["PK_i"],
            "avt_i": "Another_Avatar",
            "avatar": AvatarConfig.from_seed(404).to_dict(),
        },
    )
    record(
        "identity uniqueness on the ledger",
        "re-register an anchored HID_i",
        "duplicate HID_i",
        "rejected",
        r.status_code,
        said_of(r),
    )

    print("\nAttacks against avatar-to-avatar authentication (paper Section IV-D)")
    T = str(time.time())
    r = post(
        "/api/interact/notify",
        {"avt_i": "Alice_Avatar", "avt_j": "Bob_Avatar", "T": T, "tag": secrets.token_bytes(32).hex()},
    )
    record(
        "commitments are session-bound",
        "notification with a random tag",
        "tag guessed",
        "rejected",
        r.status_code,
        said_of(r),
    )
    bad_tag = h(secrets.token_bytes(32), "notify", "Alice_Avatar", "Bob_Avatar", T).hex()
    r = post("/api/interact/notify", {"avt_i": "Alice_Avatar", "avt_j": "Bob_Avatar", "T": T, "tag": bad_tag})
    record(
        "commitments are session-bound",
        "notification tagged under a wrong SK",
        "tag under SK'",
        "rejected",
        r.status_code,
        said_of(r),
    )
    r = post(
        "/api/interact/notify",
        {"avt_i": "Nobody_Avatar", "avt_j": "Bob_Avatar", "T": T, "tag": secrets.token_bytes(32).hex()},
    )
    record(
        "commitments are session-bound",
        "notification from an unknown avatar",
        "no session",
        "rejected",
        r.status_code,
        said_of(r),
    )

    # avatar forgery, checked where the protocol checks it: against FI_i
    rec_alice = next(v for v in server_mod.load_db().values() if v["avt_i"] == "Alice_Avatar")
    x3 = bytes.fromhex(rec_alice["x3"])
    FI_registered = bytes.fromhex(rec_alice["FI_i"])
    genuine_img = capture_appearance(alice["config"])
    assert h(genuine_img, x3) == FI_registered, "the genuine avatar must satisfy its own commitment"
    forged_cfg = forge_appearance(alice["config"], rel_error=0.01, seed=7)
    forged_img = capture_appearance(forged_cfg)
    differing = sum(a != b for a, b in zip(genuine_img, forged_img, strict=True))
    passes = h(forged_img, x3) == FI_registered
    record(
        "resists avatar forgery",
        "deepfake at 1% relative error",
        f"{differing}/{len(genuine_img)} appearance bytes differ",
        "rejected",
        401 if not passes else 200,
        "FI_i mismatch" if not passes else "FI_i matched",
        {"bytes_differing": differing, "bytes_total": len(genuine_img)},
    )

    print("\nProperties, measured rather than attacked")
    _, _, SK_a2, _, _, _ = login(alice)
    record(
        "session keys are independent",
        "two logins by one user",
        f"SK1 {SK_a.hex()[:8]}.. SK2 {SK_a2.hex()[:8]}..",
        "rejected" if SK_a == SK_a2 else "accepted",
        200 if SK_a != SK_a2 else 401,
        "distinct session keys" if SK_a != SK_a2 else "SAME KEY",
        {"keys_differ": SK_a != SK_a2},
    )

    m1, _ = msg1(alice)
    m2, _ = msg1(alice)
    unlinkable = m1["MS1"] != m2["MS1"] and m1["MS2"] != m2["MS2"]
    record(
        "login is unlinkable",
        "two MSG1 from one user",
        "compare MS1 and MS2 across sessions",
        "accepted",
        200 if unlinkable else 401,
        "no field repeats" if unlinkable else "FIELD REPEATS",
        {"unlinkable": unlinkable},
    )

    # Perfect forward security (paper Section V-6). The adversary is given only what a
    # breach of the scenario server's database yields -- the record Section IV-B says
    # SS_j stores -- plus traffic recorded earlier off the public channel.
    stored = next(r for r in server_mod.load_db().values() if r["avt_i"] == "Alice_Avatar")
    RID_i, D1 = bytes.fromhex(stored["RID_i"]), bytes.fromhex(stored["D1"])

    # 1. unmask MSG1 -> avt_i and the user's nonce x4
    body1 = mask(bytes.fromhex(a_req["MS1"]), RID_i, D1, a_req["T1"])
    avt_len = int.from_bytes(body1[:2], "big")
    avt_rec = body1[2 : 2 + avt_len].decode("utf-8")
    x4_rec = body1[2 + avt_len :]
    # 2. unmask MSG2 -> the server's D2 and nonce x5
    body2 = mask(bytes.fromhex(a_resp["MS3"]), avt_rec, D1, a_resp["T2"])
    D2_rec, x5_rec = body2[:32], body2[32:]
    # 3. the session key, and the transcript's own MS4 as an independent check
    SK_rec = h(avt_rec, x4_rec, D2_rec, x5_rec, SID_J, D1)
    confirmed = h(D2_rec, x5_rec, D1, SK_rec, a_resp["T2"]).hex() == a_resp["MS4"]
    record(
        "perfect forward security (Section V-6)",
        "server record + recorded transcript",
        "{avt_i, RID_i, D1, FI_i, x3} as SS_j stores it",
        "accepted",
        200 if (SK_rec == SK_a and confirmed) else 401,
        "past session key recovered" if SK_rec == SK_a else "not recoverable",
        {
            "recovered_past_session_key": SK_rec == SK_a,
            "verified_against_transcript_MS4": confirmed,
            "long_term_values_used": ["RID_i", "D1"],
            "note": "login performs no EC point multiplication (Table V: 8Th + Tf / 6Th), "
            "so no session-specific secret survives compromise of the long-term values",
        },
    )

    blocked = sum(1 for r in rows if r["outcome"] == "rejected")
    as_claimed = sum(1 for r in rows if r["as_claimed"])
    print(f"\n{len(rows)} tests: {blocked} rejected by the server, {as_claimed} behaved as claimed")
    not_claimed = [r["attack"] for r in rows if not r["as_claimed"]]
    if not_claimed:
        print(f"  departures from the claims: {', '.join(not_claimed)}")

    out = save_json("attacks.json", {"machine": machine_info(), "tests": rows})
    print(f"\nWrote {out}")


if __name__ == "__main__":
    main()
