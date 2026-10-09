"""
What the three repairs cost, in the paper's own units and on this machine.

Section V-6 claims perfect forward security; Table V charges the login phase 8Th + Tf on
the user side and 6Th on the server side, with no elliptic-curve point multiplication
anywhere. A session key agreed without a public-key operation cannot survive compromise
of the long-term values it is derived from, and bench/attacks.py reconstructs a past
session key from the record Section IV-B has SS_j store. Restoring the property means
putting back the operation the cost figures left out, so the honest comparison is between
the repaired scheme and the schemes it is measured against -- every one of which performs
three to seven point multiplications per side.

The three repairs, each expressed as a delta on Table V and Table VI:

  R1  forward secrecy      an ephemeral Diffie-Hellman value replaces the per-session
                           nonce rather than being added to it: x4 becomes the user's
                           ephemeral point R_u and x5 the server's R_s, and the session
                           key takes the shared secret Z = r_u R_s = r_s R_u as a further
                           input. +2Tm per side (one to form the point, one for Z);
                           +160 bits on each of MS1 and MS3, since a point is 320 bits in
                           the paper's size model where a nonce is 160.

  R2  indexable login      MSG1 carries a one-time pseudonym the server resolves in a
                           single lookup, ratcheted as P^(k+1) = h(P^(k) || SK). +1Th per
                           side, +160 bits user to server. Removes the linear scan
                           measured in bench/scalability.py.

  R3  full mask coverage   counter-mode expansion of the two masks to the length of their
                           payloads. +1Th per side, nothing on the wire.

A fourth repair, deriving the biometric key from the enrolled bits rather than the
codeword (bench/key_entropy.py), changes registration and Rep only: no login operation and
no login traffic, 16 bytes of helper data at rest.

Usage: python bench/repaired.py [--label laptop]
"""

import argparse

from common import (
    PAPER_COMMUNICATION_SPLIT,
    PAPER_COMPUTATION,
    PAPER_LOGIN_OPS,
    PAPER_PRIMITIVES,
    load_json,
    machine_info,
    save_json,
)

# Operation and bit deltas per repair: (user ops, server ops, user bits, server bits).
# Ops are counts of the paper's Table IV primitives.
REPAIRS = {
    "R1 forward secrecy": ({"Tm": 2}, {"Tm": 2}, 160, 160),
    "R2 indexable login": ({"Th": 1}, {"Th": 1}, 160, 0),
    "R3 mask coverage": ({"Th": 1}, {"Th": 1}, 0, 0),
}


def cost(ops, primitives):
    """Milliseconds for a bag of Table IV primitives."""
    return sum(n * primitives[name] for name, n in ops.items())


def side_ops(side, upto):
    """The published login operations for one side, plus the repairs applied so far."""
    ops = dict(PAPER_LOGIN_OPS[side])
    for name in upto:
        delta = REPAIRS[name][0 if side == "user" else 1]
        for prim, n in delta.items():
            ops[prim] = ops.get(prim, 0) + n
    return ops


def ops_str(ops):
    order = ["Th", "Ta", "Tm", "Tf", "Tbh", "Tbp"]
    return " + ".join(f"{n}{p}" if n > 1 else p for p in order for n in [ops.get(p, 0)] if n)


def build(primitives, label):
    """Cumulative cost of the published scheme and of each repair, in `primitives`."""
    names = list(REPAIRS)
    rows = []
    for i in range(len(names) + 1):
        upto = names[:i]
        u_ops, s_ops = side_ops("user", upto), side_ops("server", upto)
        base = PAPER_COMMUNICATION_SPLIT["Proposed (paper)"]
        u_bits = base["user"] + sum(REPAIRS[n][2] for n in upto)
        s_bits = base["server"] + sum(REPAIRS[n][3] for n in upto)
        rows.append(
            {
                "stage": "as published" if i == 0 else f"+ {names[i - 1]}",
                "user_ops": ops_str(u_ops),
                "server_ops": ops_str(s_ops),
                "user_ms": cost(u_ops, primitives),
                "server_ms": cost(s_ops, primitives),
                "user_bits": u_bits,
                "server_bits": s_bits,
                "total_bits": u_bits + s_bits,
            }
        )
    for r in rows:
        r["total_ms"] = r["user_ms"] + r["server_ms"]
    return {"label": label, "rows": rows}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", default="laptop")
    args = ap.parse_args()

    paper = {k: v["user"] for k, v in PAPER_PRIMITIVES.items()}
    paper_server = {k: v["server"] for k, v in PAPER_PRIMITIVES.items()}
    measured = load_json(f"primitives_{args.label}.json")["ms"]

    # In the paper's units the two sides use different device timings, so build twice and
    # take the user column from one and the server column from the other.
    in_paper_user = build(paper, "paper")
    in_paper_server = build(paper_server, "paper")
    in_paper = {
        "label": "paper Table IV",
        "rows": [
            {
                **u,
                "server_ops": s["server_ops"],
                "server_ms": s["server_ms"],
                "total_ms": u["user_ms"] + s["server_ms"],
            }
            for u, s in zip(in_paper_user["rows"], in_paper_server["rows"], strict=True)
        ],
    }
    on_machine = build(measured, args.label)

    for title, data in (
        ("the paper's Table IV timings", in_paper),
        (f"this machine ({args.label})", on_machine),
    ):
        print(f"\nCumulative cost of the repairs, in {title}")
        print(
            f"  {'stage':<22} {'user ops':<16} {'server ops':<12} {'user':>9} {'server':>9} "
            f"{'total':>9} {'bits':>6}"
        )
        for r in data["rows"]:
            print(
                f"  {r['stage']:<22} {r['user_ops']:<16} {r['server_ops']:<12} "
                f"{r['user_ms']:>8.3f}  {r['server_ms']:>8.3f}  {r['total_ms']:>8.3f}  "
                f"{r['total_bits']:>5}"
            )

    final = in_paper["rows"][-1]
    print("\nThe repaired scheme against the schemes the paper measures it against")
    print("  (paper Table IV / Table VI units)")
    print(f"  {'scheme':<26} {'user':>9} {'server':>9} {'total':>9} {'bits':>6}")
    table = [
        (name, u, s, PAPER_COMMUNICATION_SPLIT[name]["total"])
        for name, (u, s) in PAPER_COMPUTATION.items()
        if not name.startswith("Proposed")
    ]
    table.append(
        (
            "Proposed, as published",
            *PAPER_COMPUTATION["Proposed (paper)"],
            PAPER_COMMUNICATION_SPLIT["Proposed (paper)"]["total"],
        )
    )
    table.append(("Proposed, repaired", final["user_ms"], final["server_ms"], final["total_bits"]))
    for name, u, s, bits in sorted(table, key=lambda r: r[1] + r[2]):
        mark = " <-" if name.startswith("Proposed, repaired") else ""
        print(f"  {name:<26} {u:>8.3f}  {s:>8.3f}  {u + s:>8.3f}  {bits:>5}{mark}")

    cheapest_other = min(u + s for n, u, s, _ in table if not n.startswith("Proposed"))
    margin = (cheapest_other - final["total_ms"]) / cheapest_other * 100
    others = [b for n, _, _, b in table if not n.startswith("Proposed")]
    comm_rank = sorted([*others, final["total_bits"]]).index(final["total_bits"]) + 1
    print(
        f"\n  Repaired, the scheme is still {margin:.0f}% cheaper in computation than the "
        f"next cheapest of\n  the compared set, and {comm_rank}th of {len(others) + 1} in "
        f"communication, where as published it was 1st."
    )

    out = save_json(
        "repaired.json",
        {
            "machine": machine_info(),
            "repairs": {
                k: {"user_ops": v[0], "server_ops": v[1], "user_bits": v[2], "server_bits": v[3]}
                for k, v in REPAIRS.items()
            },
            "in_paper_units": in_paper,
            "on_this_machine": on_machine,
            "comparison": [
                {"scheme": n, "user_ms": u, "server_ms": s, "total_ms": u + s, "bits": b}
                for n, u, s, b in table
            ],
            "margin_percent_vs_next_cheapest": margin,
            "communication_rank": comm_rank,
        },
    )
    print(f"\nWrote {out}")


if __name__ == "__main__":
    main()
