"""
Scenario Server SS_j (paper Section IV).

Flask app implementing the server side of every phase: initialization (IV-A),
registration (IV-B), login and mutual authentication (IV-C), and the commitment
distribution for avatar-to-avatar authentication (IV-D). It also hosts the shared
scene, the public-channel relay and, for the demo, a console, an event stream
and an attack harness.
"""

import argparse
import collections
import hmac
import json
import logging
import os
import queue
import threading
import time

from flask import Flask, Response, g, jsonify, render_template, request

import demo_events
import storage
from avatar_render import render_avatar_svg
from avatar_sim import AvatarConfig, capture_appearance, forge_appearance
from blockchain_sim import BlockchainSim
from config import DATA_DIR, DEFAULT_PORT, NONCE_LEN, SESSION_TTL, SID_J, TS_WINDOW
from crypto_utils import ECCurveSim, asym_ENC, generate_random_nonce, h, mask, sym_ENC
from serve import lan_ip, serve

app = Flask(__name__)
app.config["TEMPLATES_AUTO_RELOAD"] = True  # edit the demo pages without restarting

# ---------------------------------------------------------
# Scenario Server (SS_j) State and DB
# ---------------------------------------------------------
LOCAL_DB_FILE = os.path.join(DATA_DIR, "server_db.json")
SERVER_KEYS_FILE = os.path.join(DATA_DIR, "server_keys.pem")
SESSIONS_FILE = os.path.join(DATA_DIR, "server_sessions.json")
blockchain = BlockchainSim()

# Replay cache: MS2 (hex) -> time after which it can no longer pass the freshness check
seen_login_msgs = {}


def load_db():
    """Registered users: {HID_i: {avt_i, RID_i, D1, FI_i, x3}}."""
    return storage.read_json(LOCAL_DB_FILE)


def save_db(data):
    storage.write_json(LOCAL_DB_FILE, data)


def load_sessions():
    """Unexpired login sessions: {avt_i: {SK, expires}}."""
    now = time.time()
    return {avt: s for avt, s in storage.read_json(SESSIONS_FILE).items() if s["expires"] > now}


def save_session(avt_i, SK):
    """Records SK_Ui-SSj for the avatar; the avatar authentication phase encrypts under it."""
    with storage.lock:
        sessions = load_sessions()
        sessions[avt_i] = {"SK": SK.hex(), "expires": time.time() + SESSION_TTL}
        storage.write_json(SESSIONS_FILE, sessions)


def is_replay(MS2_hex, T1):
    """True if this exact login message was already accepted within its freshness window."""
    now = time.time()
    with storage.lock:
        for k in [k for k, until in seen_login_msgs.items() if until < now]:
            del seen_login_msgs[k]
        if MS2_hex in seen_login_msgs:
            return True
        seen_login_msgs[MS2_hex] = T1 + TS_WINDOW
        return False


def find_login_record(db, MS1_bytes, MS2_bytes, T1):
    """
    Identifies the user behind an anonymous login request {MS1, MS2, T1}.
    For each registered (RID_i, D1), unmask MS1 and recompute MS2; only the
    right record yields a match. No identifier crosses the public channel.
    Returns (record, avt_i, x4) or None.
    """
    for rec in db.values():
        RID_i = bytes.fromhex(rec["RID_i"])
        D1 = bytes.fromhex(rec["D1"])
        # (avt_i || x4) = MS1 XOR h(RID_i || D1 || T1)
        avt_and_x4 = mask(MS1_bytes, RID_i, D1, T1)
        # Format: [2-byte big-endian avt_len][avt_bytes][x4 (NONCE_LEN bytes)]
        avt_len = int.from_bytes(avt_and_x4[:2], "big")
        if 2 + avt_len + NONCE_LEN != len(avt_and_x4):
            continue
        try:
            avt_i = avt_and_x4[2 : 2 + avt_len].decode("utf-8")
        except UnicodeDecodeError:
            continue
        x4 = avt_and_x4[2 + avt_len :]
        # MS2' = h(RID_i || D1 || avt'_i || x'_4 || T1) =? MS2
        if hmac.compare_digest(h(RID_i, D1, avt_i, x4, T1), MS2_bytes) and avt_i == rec["avt_i"]:
            return rec, avt_i, x4
    return None


# ---------------------------------------------------------
# Phase 1: Initialization (paper Section IV-A)
# SS_j samples sk_SSj in Z_q and derives PK_SSj = sk_SSj * P.
# The keypair is persisted so RID_i values stay valid across restarts.
# ---------------------------------------------------------
def load_or_create_server_keys():
    if os.path.exists(SERVER_KEYS_FILE):
        with open(SERVER_KEYS_FILE, "rb") as f:
            return ECCurveSim.deserialize_private_key(f.read())
    sk = ECCurveSim.generate_private_key()
    with open(SERVER_KEYS_FILE, "wb") as f:
        f.write(ECCurveSim.serialize_private_key(sk))
    return sk


sk_SSj_key = load_or_create_server_keys()
sk_SSj = ECCurveSim.private_scalar_bytes(sk_SSj_key)
PK_SSj = ECCurveSim.serialize_public_key(ECCurveSim.derive_public_key(sk_SSj_key))


# ---------------------------------------------------------
# Endpoints
# ---------------------------------------------------------


@app.route("/", methods=["GET"])
def index():
    return render_template("index.html")


@app.route("/api/ping", methods=["GET"])
def ping():
    return jsonify({"status": "success", "message": "Connected to Scenario Server!"})


@app.route("/api/params", methods=["GET"])
def params():
    """
    Public system parameters {Ep, q, G, P, PK_SSj, SID_j, h(.)} published after initialization.
    """
    return jsonify(
        {"server_time": time.time(), "curve": "secp256r1", "hash": "sha256", "SID_j": SID_J, "PK_SSj": PK_SSj}
    )


@app.route("/api/register", methods=["POST"])
def register():
    """
    Phase 2: User Registration
    Receives: {HID_i, PK_i, avt_i, avatar} over the (assumed) secure registration channel.
    `avatar` is the avatar as presented in the XR registration session; SS_j
    captures Img_i from it itself rather than trusting client-supplied bytes.
    """
    req = request.json or {}
    HID_i = req.get("HID_i")
    PK_i_pem = req.get("PK_i")
    avt_i = req.get("avt_i")
    if not all(isinstance(v, str) and v for v in (HID_i, PK_i_pem, avt_i)):
        return jsonify({"error": "Missing HID_i, PK_i or avt_i"}), 400

    print(f"\n[SERVER] --- Received Registration Request for HID: {HID_i[:16]}... ---")

    try:
        avatar = AvatarConfig.from_dict(req.get("avatar") or {})
        ECCurveSim.deserialize_public_key(PK_i_pem)
    except ValueError as e:
        print(f"[SERVER] [ERROR] {e}")
        return jsonify({"error": str(e)}), 400

    print("  [SERVER] [+] Capturing rendered avatar appearance Img_i from the XR session...")
    Img_i = capture_appearance(avatar)

    print("  [SERVER] [+] Generating nonces (x2, x3) and computing Server Identifiers (RID_i, D1)...")
    # Generate nonces
    x2 = generate_random_nonce()
    x3 = generate_random_nonce()

    # Compute RID_i = h(avt_i || SID_j || sk_SSj), D1 = h(RID_i || x2)
    RID_i = h(avt_i, SID_J, sk_SSj)
    D1 = h(RID_i, x2)

    print("  [SERVER] [+] Deriving First-Image Commitment FI_i = h(Img_i || x3)...")
    FI_i = h(Img_i, x3)

    # Uniqueness of (avt_i, HID_i) against local records and the blockchain, checked
    # and recorded under one lock so two simultaneous registrations cannot both pass.
    # The blockchain only holds (HID_i, PK_i), so avt_i can only be checked locally.
    with storage.lock:
        db = load_db()
        if HID_i in db or any(rec["avt_i"] == avt_i for rec in db.values()):
            print("[SERVER] [ERROR] Avatar/Identity already registered locally.")
            return jsonify({"error": "Avatar/Identity already registered locally"}), 409
        if blockchain.retrieve(HID_i) is not None:
            print("[SERVER] [ERROR] Identity already anchored on Blockchain.")
            return jsonify({"error": "Identity already anchored on Blockchain"}), 409

        print("  [SERVER] [+] Storing credentials locally and uploading (HID_i, PK_i) to Blockchain...")
        db[HID_i] = {"avt_i": avt_i, "RID_i": RID_i.hex(), "D1": D1.hex(), "FI_i": FI_i.hex(), "x3": x3.hex()}
        save_db(db)
        blockchain.upload(HID_i, PK_i_pem)

    # Encrypt (RID_i, D1) with User's Public Key using ECIES
    print("  [SERVER] [+] Encrypting (RID_i, D1) with User's Public Key using true ECIES...")
    K = asym_ENC(PK_i_pem, json.dumps({"RID_i": RID_i.hex(), "D1": D1.hex()}).encode("utf-8")).hex()

    print("  [SERVER] [*] Registration Complete. Sending encrypted payload back to client.")
    return jsonify({"K": K})


@app.route("/api/login", methods=["POST"])
def login():
    """
    Phase 3: Login & Authentication
    Receives: {MS1, MS2, T1} -- exactly the paper's MSG1, with no plaintext identifier.
    """
    req = request.json or {}
    try:
        MS1_bytes = bytes.fromhex(req["MS1"])
        MS2_bytes = bytes.fromhex(req["MS2"])
        T1 = str(req["T1"])
        T1_val = float(T1)
    except (KeyError, TypeError, ValueError):
        return jsonify({"error": "Malformed login request"}), 400

    print("\n[SERVER] --- Received anonymous Login Request ---")

    print("  [SERVER] [+] Checking Timestamp freshness (T1)...")
    if abs(time.time() - T1_val) > TS_WINDOW:
        print("[SERVER] [ERROR] Timestamp expired.")
        return jsonify({"error": "Timestamp expired"}), 401

    print("  [SERVER] [+] Unmasking MS1 and verifying MS2 against registered records...")
    match = find_login_record(load_db(), MS1_bytes, MS2_bytes, T1)
    if match is None:
        print("[SERVER] [ERROR] MS2 verification failed! Client authentication rejected.")
        return jsonify({"error": "Authentication failed"}), 401
    user_record, avt_i, x4 = match
    D1 = bytes.fromhex(user_record["D1"])
    print(f"      [OK] MS2 verified -- Client authenticated as avatar {avt_i}.")
    print(f"      Recovered x4: {x4.hex()[:16]}...")

    if is_replay(MS2_bytes.hex(), T1_val):
        print("[SERVER] [ERROR] Replayed login message rejected.")
        return jsonify({"error": "Replayed request"}), 401

    print("  [SERVER] [+] Generating server nonce (x5) and timestamp (T2)...")
    x5 = generate_random_nonce()
    D2 = h(avt_i, SID_J, x5)
    T2 = str(time.time())

    print("  [SERVER] [+] Constructing Challenge Response (MS3, MS4) and Session Key (SK)...")
    # MS3 = (D2 || x5) XOR h(avt_i || D1 || T2); D2 is 32 bytes, x5 is NONCE_LEN bytes
    MS3_bytes = mask(D2 + x5, avt_i, D1, T2)

    # SK = h(avt_i || x4 || D2 || x5 || SID_j || D1)
    SK_Ui_SSj = h(avt_i, x4, D2, x5, SID_J, D1)

    # MS4 = h(D2 || x5 || D1 || SK || T2)
    MS4_bytes = h(D2, x5, D1, SK_Ui_SSj, T2)

    save_session(avt_i, SK_Ui_SSj)
    g.demo_avt = avt_i  # for the demo console only
    print(f"      Session Key (SK): {SK_Ui_SSj.hex()[:16]}...")
    print("  [SERVER] [*] Login Accepted. Sending response to client.")
    return jsonify({"MS3": MS3_bytes.hex(), "MS4": MS4_bytes.hex(), "T2": T2})


# ---------------------------------------------------------
# Phase 4 support: the shared virtual scene and the public channel
# ---------------------------------------------------------
# Neither is authenticated: the scene is whatever each client renders, and the
# channel is a Dolev-Yao network the adversary can read, inject into and
# replay on. All security comes from the protocol messages themselves.
state_lock = threading.Lock()
mail_arrived = threading.Condition(state_lock)  # wakes long-polling receivers
scene = {}  # avt -> avatar config as currently rendered in the scene
mailboxes = {}  # avt -> list of {"type", "from", "body", "at"}

# Demo attack "takeover": the adversary controls the network, so messages for a
# hijacked avatar reach the impostor instead (see _impostor below).
hijacked = {}  # victim avt -> queue.Queue of (msg_type, body)


def deliver(to, msg_type, sender, body):
    inbox = hijacked.get(to)
    if inbox is not None:
        inbox.put((msg_type, body))
        return
    with state_lock:
        mailboxes.setdefault(to, []).append(
            {"type": msg_type, "from": sender, "body": body, "at": time.time()}
        )
        mail_arrived.notify_all()


@app.route("/api/scene/<avt>", methods=["PUT"])
def scene_render(avt):
    """A client renders an avatar under the name `avt` (no authentication, as in a real scene)."""
    try:
        config = AvatarConfig.from_dict(request.json or {})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    with state_lock:
        scene[avt] = config.to_dict()
    return jsonify({"status": "rendered"})


@app.route("/api/scene/<avt>", methods=["DELETE"])
def scene_leave(avt):
    """The avatar leaves the scene."""
    with state_lock:
        scene.pop(avt, None)
    return jsonify({"status": "left"})


@app.route("/api/scene/<avt>", methods=["GET"])
def scene_view(avt):
    """What any observer sees when looking at avatar `avt` in the scene."""
    with state_lock:
        config = scene.get(avt)
    if config is None:
        return jsonify({"error": "Avatar not in scene"}), 404
    return jsonify(config)


@app.route("/api/channel/send", methods=["POST"])
def channel_send():
    req = request.json or {}
    if not all(isinstance(req.get(k), str) for k in ("to", "from", "type")):
        return jsonify({"error": "Malformed message"}), 400
    deliver(req["to"], req["type"], req["from"], req.get("body"))
    return jsonify({"status": "sent"})


@app.route("/api/channel/recv", methods=["GET"])
def channel_recv():
    """
    Pops the oldest message of `type` for `to` that arrived after `since`.
    With `wait` (seconds, max 10) the request is held open until a message
    arrives -- long polling, so idle clients do not hammer the server.
    """
    to, msg_type = request.args.get("to"), request.args.get("type")
    since = float(request.args.get("since", 0))
    deadline = time.time() + min(max(float(request.args.get("wait", 0)), 0), 10)
    with mail_arrived:
        while True:
            box = mailboxes.get(to, [])
            for i, msg in enumerate(box):
                if msg["type"] == msg_type and msg["at"] >= since:
                    return jsonify(box.pop(i))
            remaining = deadline - time.time()
            if remaining <= 0:
                return jsonify({}), 204
            mail_arrived.wait(remaining)


@app.route("/api/blockchain/<HID>", methods=["GET"])
def blockchain_read(HID):
    """Public ledger read: PK for a pseudo-identity HID."""
    PK = blockchain.retrieve(HID)
    if PK is None:
        return jsonify({"error": "HID not on chain"}), 404
    return jsonify({"HID": HID, "PK": PK})


def find_record_by_avatar(db, avt):
    for rec in db.values():
        if rec["avt_i"] == avt:
            return rec
    return None


@app.route("/api/interact/notify", methods=["POST"])
def interact_notify():
    """
    Phase 4, step 2: Ui notifies SS_j that it wants to interact with Uj.
    Receives: {avt_i, avt_j, T, tag} with tag = h(SK_Ui-SSj || "notify" || avt_i || avt_j || T).
    (The tag is our addition: the paper leaves the notification unauthenticated.)

    SS_j distributes the registered first-image commitments, each encrypted
    under the recipient's login session key:
        D3 = ENC_{SK_Uj-SSj}(FI_i || x3_j)  -> Uj
        D4 = ENC_{SK_Ui-SSj}(FI_j || x3_i)  -> Ui
    Each party gets the counterpart's commitment plus its OWN nonce x3, so it
    can recompute its own commitment from the image the counterpart captured.
    """
    req = request.json or {}
    try:
        avt_i, avt_j = str(req["avt_i"]), str(req["avt_j"])
        T = str(req["T"])
        tag = bytes.fromhex(req["tag"])
        T_val = float(T)
    except (KeyError, TypeError, ValueError):
        return jsonify({"error": "Malformed notification"}), 400

    print(f"\n[SERVER] --- Interaction notification: {avt_i} -> {avt_j} ---")
    if abs(time.time() - T_val) > TS_WINDOW:
        return jsonify({"error": "Timestamp expired"}), 401

    sessions = load_sessions()
    if avt_i not in sessions:
        return jsonify({"error": "Initiator has no active session"}), 401
    SK_i = bytes.fromhex(sessions[avt_i]["SK"])
    if not hmac.compare_digest(h(SK_i, "notify", avt_i, avt_j, T), tag):
        print("[SERVER] [ERROR] Notification tag invalid.")
        return jsonify({"error": "Notification authentication failed"}), 401
    if avt_j not in sessions:
        return jsonify({"error": "Target avatar has no active session"}), 404
    SK_j = bytes.fromhex(sessions[avt_j]["SK"])

    db = load_db()
    rec_i, rec_j = find_record_by_avatar(db, avt_i), find_record_by_avatar(db, avt_j)
    FI_i, x3_i = bytes.fromhex(rec_i["FI_i"]), bytes.fromhex(rec_i["x3"])
    FI_j, x3_j = bytes.fromhex(rec_j["FI_i"]), bytes.fromhex(rec_j["x3"])

    print("  [SERVER] [+] Encrypting first-image commitments D3 -> Uj, D4 -> Ui...")
    D3 = sym_ENC(SK_j, FI_i + x3_j)
    D4 = sym_ENC(SK_i, FI_j + x3_i)
    deliver(avt_j, "D3", "SS", {"D3": D3.hex(), "peer": avt_i})
    return jsonify({"D4": D4.hex()})


# ---------------------------------------------------------
# Observability for the demo console
# ---------------------------------------------------------
# Purely additive: a bounded log of API traffic plus read-only views of the
# scene, the ledger and this server's own database. Nothing here participates
# in the protocol, and no handler above is aware of it.
WIRE_LOG = collections.deque(maxlen=300)

_QUIET_PATHS = ("/api/observer", "/api/events", "/api/scene", "/api/ping", "/api/params")

_STEP_LABEL = {
    "/api/register": ("IV-B", "Registration: FI_i anchored, (HID_i, PK_i) to chain"),
    "/api/login": ("IV-C", "Login: MS1, MS2 in / MS3, MS4 out"),
    "/api/interact/notify": ("IV-D", "Commitments distributed: D3 to Uj, D4 to Ui"),
    "/api/channel/send": ("IV-D", "Avatar message relayed"),
    "/api/channel/recv": ("IV-D", "Avatar message delivered"),
}


def _wire_label(path, method):
    if path.startswith("/api/scene/"):
        avt = path.rsplit("/", 1)[-1]
        if method == "PUT":
            return "IV-D", f"{avt} entered the scene"
        if method == "DELETE":
            return "IV-D", f"{avt} left the scene"
        return "IV-D", f"{avt} appearance captured by an observer"
    if path.startswith("/api/blockchain/"):
        return "IV-D", "Ledger read: PK looked up by HID"
    return _STEP_LABEL.get(path, ("", path))


@app.after_request
def _record_wire(resp):
    path, method = request.path, request.method
    if not path.startswith("/api/") or path in _QUIET_PATHS:
        return resp
    # An empty mailbox poll is not a protocol event.
    if path.startswith("/api/channel/recv") and resp.status_code == 204:
        return resp
    phase, label = _wire_label(path, method)
    WIRE_LOG.append(
        {
            "at": round(time.time(), 3),
            "method": method,
            "path": path,
            "status": resp.status_code,
            "ok": resp.status_code < 400,
            "phase": phase,
            "label": label,
        }
    )
    return resp


@app.route("/api/events", methods=["GET"])
def events():
    since = float(request.args.get("since", 0))
    return jsonify([e for e in list(WIRE_LOG) if e["at"] > since])


@app.route("/api/scene", methods=["GET"])
def scene_list():
    """Everyone currently visible in the scene."""
    with state_lock:
        return jsonify({"avatars": dict(scene)})


@app.route("/api/observer", methods=["GET"])
def observer():
    """
    Everything the demo console shows, in one read.

    The point of the 'stored' view is that an examiner can see exactly what
    SS_j keeps: {avt_i, RID_i, D1, FI_i, x3} per user and nothing else. The
    user's ID_i, PW_i, BIO_i, r_i, sigma_i and sk_i appear nowhere, and the
    ledger holds only (HID_i, PK_i).
    """
    db = load_db()
    chain = blockchain.all_entries()
    sessions = load_sessions()
    with state_lock:
        scene_now = dict(scene)

    server_fields = sorted({k for rec in db.values() for k in rec})
    return jsonify(
        {
            "SID_j": SID_J,
            "scene": scene_now,
            "sessions": sorted(sessions.keys()),
            "blockchain": [
                {"HID": hid, "PK_pem_bits": len(pk.encode()) * 8, "PK": pk} for hid, pk in chain.items()
            ],
            # Prefixes only: RID_i and D1 in full would let anyone who can open the
            # console build a valid login for that user.
            "server_db": [
                dict({k: (v if k == "avt_i" else v[:10] + "…") for k, v in rec.items()}, HID_i=hid)
                for hid, rec in db.items()
            ],
            "server_fields": server_fields,
            "never_stored": ["ID_i", "PW_i", "BIO_i", "r_i", "sigma_i", "sk_i", "SK_ij"],
            "events": list(WIRE_LOG)[-60:],
            "now": time.time(),
        }
    )


@app.route("/api/avatar.svg", methods=["GET"])
def avatar_svg():
    """Renders a scene avatar for the console."""
    avt = request.args.get("avt", "")
    with state_lock:
        config = scene.get(avt)
    if config is None:
        return Response("<svg xmlns='http://www.w3.org/2000/svg'/>", mimetype="image/svg+xml")
    svg = render_avatar_svg(
        AvatarConfig.from_dict(config),
        label=request.args.get("label", avt),
        uid=request.args.get("uid", "o"),
        badge=request.args.get("badge"),
        badge_color=request.args.get("color", "#2a78d6"),
    )
    return Response(svg, mimetype="image/svg+xml", headers={"Cache-Control": "no-store"})


@app.route("/api/attack/<kind>", methods=["POST"])
def attack(kind):
    """
    Demo harness: performs an attack from the paper's threat model against this
    server's own public API, and reports what the server did.

    Nothing here weakens the server. Every request below goes through the same
    handlers a real attacker would reach; the endpoint only saves the operator
    from composing the requests by hand during a presentation. Its traffic is
    labelled X-Demo-Actor: Attacker so the console draws it on its own lane.
    """
    body = request.get_json(force=True, silent=True) or {}
    base = f"http://127.0.0.1:{request.environ.get('SERVER_PORT', DEFAULT_PORT)}"
    import requests as rq

    as_attacker = {"X-Demo-Actor": demo_events.ATTACKER}

    def announce(title, note, explain):
        demo_events.emit(
            "attack", "V", demo_events.ATTACKER, title=title, note=note, plain=title, explain=explain
        )

    def verdict(resp, expect_reject=True):
        rejected = resp.status_code >= 400
        said = (
            resp.json().get("error")
            if resp.headers.get("content-type", "").startswith("application/json")
            else resp.text
        )[:300]
        result = {
            "kind": kind,
            "http_status": resp.status_code,
            "server_said": said,
            "rejected": rejected,
            "verdict": "blocked" if rejected == expect_reject else "GOT THROUGH",
        }
        demo_events.emit(
            "attack_result",
            "V",
            demo_events.ATTACKER,
            ok=rejected == expect_reject,
            title=ATTACK_TITLES.get(kind, kind),
            note=said,
            attack=kind,
        )
        return jsonify(result)

    if kind == "clone":
        # Sybil: register a fresh HID under an avatar name that already exists.
        db = load_db()
        if not db:
            return jsonify({"error": "Register a user first"}), 400
        victim = next(iter(db.values()))["avt_i"]
        announce(
            "Clone registration",
            f"register a second identity under {victim}",
            f"sign up a second, fake {victim}",
        )
        sk = ECCurveSim.generate_private_key()
        payload = {
            "HID_i": h("clone", str(time.time())).hex(),
            "PK_i": ECCurveSim.serialize_public_key(ECCurveSim.derive_public_key(sk)),
            "avt_i": victim,
            "avatar": AvatarConfig.from_seed(31337).to_dict(),
        }
        return verdict(rq.post(f"{base}/api/register", json=payload, headers=as_attacker, timeout=10))

    if kind == "tamper":
        # A login message with fields the attacker made up.
        announce(
            "Forged login",
            "MS1 / MS2 made up without any user's secrets",
            "a made-up login, without knowing anyone's password",
        )
        payload = {"MS1": os.urandom(40).hex(), "MS2": os.urandom(32).hex(), "T1": str(time.time())}
        return verdict(rq.post(f"{base}/api/login", json=payload, headers=as_attacker, timeout=10))

    if kind == "stale":
        # A login sent long after its timestamp's window closed.
        announce(
            "Stale timestamp",
            f"T1 set {TS_WINDOW + 120}s in the past",
            f"a login message sent {TS_WINDOW + 120} seconds too late",
        )
        payload = {
            "MS1": os.urandom(40).hex(),
            "MS2": os.urandom(32).hex(),
            "T1": str(time.time() - (TS_WINDOW + 120)),
        }
        return verdict(rq.post(f"{base}/api/login", json=payload, headers=as_attacker, timeout=10))

    if kind == "notify":
        # Trigger D3/D4 issuance for a pair the attacker chose, with no session tag.
        db = load_db()
        avts = [rec["avt_i"] for rec in db.values()]
        if len(avts) < 2:
            return jsonify({"error": "Register two users first"}), 400
        announce(
            "Forged notification",
            f"ask SS_j for the commitments of {avts[0]} and {avts[1]}",
            f"ask for {avts[0]}'s and {avts[1]}'s avatar fingerprints without logging in",
        )
        payload = {"avt_i": avts[0], "avt_j": avts[1], "T": str(time.time()), "tag": os.urandom(32).hex()}
        return verdict(rq.post(f"{base}/api/interact/notify", json=payload, headers=as_attacker, timeout=10))

    if kind == "deepfake":
        # Replace a victim's avatar in the scene with a GAN-style reconstruction.
        avt = body.get("avt")
        rel = float(body.get("rel_error", 0.01))
        with state_lock:
            config = scene.get(avt)
        if config is None:
            return jsonify({"error": f"{avt} is not in the scene"}), 400
        genuine = AvatarConfig.from_dict(config)
        forged = forge_appearance(genuine, rel_error=rel, seed=int(time.time()) % 9999)
        img_g, img_f = capture_appearance(genuine), capture_appearance(forged)
        differing = sum(a != b for a, b in zip(img_g, img_f, strict=False))
        with state_lock:
            scene[avt] = forged.to_dict()
        demo_events.mark_forged(avt)
        demo_events.emit(
            "attack",
            "V",
            demo_events.ATTACKER,
            title="Deepfake injected",
            note=f"{avt} replaced in the scene · {differing}/{len(img_g)} appearance bytes differ",
            victim=avt,
            plain="Deepfake injected",
            explain=f"{avt} swapped for a look-alike ({differing} of {len(img_g)} details differ)",
        )
        return jsonify(
            {
                "kind": kind,
                "avt": avt,
                "rel_error": rel,
                "bytes_total": len(img_g),
                "bytes_differing": differing,
                "Img_genuine": img_g.hex(),
                "Img_forged": img_f.hex(),
                "svg_genuine": render_avatar_svg(genuine, label="genuine", uid="dg"),
                "svg_forged": render_avatar_svg(forged, label="deepfake", uid="df"),
                "verdict": "swapped in scene -- the next authentication against it must fail",
            }
        )

    if kind == "takeover":
        # A pixel-perfect copy of the victim's avatar AND control of the network:
        # the look is identical, but the impostor does not hold the victim's secrets.
        avt = body.get("avt")
        with state_lock:
            in_scene = avt in scene
        record = find_record_by_avatar(load_db(), avt) if avt else None
        if not in_scene or record is None:
            return jsonify({"error": f"{avt} is not in the scene"}), 400
        if avt in hijacked:
            return jsonify({"error": f"{avt} is already taken over"}), 400
        hid = next(k for k, rec in load_db().items() if rec["avt_i"] == avt)
        hijacked[avt] = queue.Queue()
        demo_events.emit(
            "attack",
            "V",
            demo_events.ATTACKER,
            title="Perfect-copy takeover",
            note=f"identical {avt} in the scene + messages for {avt} rerouted to the attacker",
            victim=avt,
            impostor=True,
            plain="Perfect-copy takeover",
            explain=f"an identical {avt}, and the attacker now answers {avt}'s messages",
        )
        threading.Thread(target=_impostor, args=(avt, hid), daemon=True).start()
        return jsonify(
            {"kind": kind, "avt": avt, "verdict": "armed", "message": f"Now verify {avt} from another device"}
        )

    if kind == "replay":
        # Proxied to the victim's device agent, which holds the exact bytes it
        # last put on the wire. Only devices that announced themselves to this
        # server can be targeted.
        devices = demo_events.known_devices()
        target = devices.get(body.get("device"), {}).get("addr")
        if not target:
            return jsonify({"error": "Pick a device that is online"}), 400
        announce(
            "Replay a recorded login",
            f"resend {body.get('device')}'s last MSG1 byte for byte",
            f"resend a login recorded from {body.get('device')}'s device",
        )
        # A device on a LAN announces "ip:port"; one behind a proxy announces a full
        # https:// base URL. Accept either.
        base = target if target.startswith(("http://", "https://")) else f"http://{target}"
        try:
            resp = rq.post(f"{base}/api/attack/replay", json={}, timeout=10)
            data = resp.json()
        except Exception as e:  # noqa: BLE001
            return jsonify({"error": f"device {target} unreachable: {e}"}), 502
        if "rejected" in data:
            demo_events.emit(
                "attack_result",
                "V",
                demo_events.ATTACKER,
                ok=data["rejected"],
                title=ATTACK_TITLES["replay"],
                note=data.get("server_said"),
                attack="replay",
            )
        return jsonify(dict(data, kind="replay"))

    return jsonify({"error": f"unknown attack '{kind}'"}), 404


def _impostor(victim, victim_hid, patience=90):
    """
    Answers one avatar-authentication attempt in place of `victim`.

    It can do everything a network attacker can: read the request, capture the
    requester's appearance, look up public keys, and send messages "from" the
    victim. What it cannot do is open D3 (sealed under the victim's session key)
    or compute D6 = D5 * sk_victim, so its step-5 proof is a guess.
    """
    inbox = hijacked[victim]
    ATT = demo_events.ATTACKER
    try:
        deadline = time.time() + patience
        request_msg = None
        while time.time() < deadline:
            try:
                msg_type, body = inbox.get(timeout=1)
            except queue.Empty:
                continue
            if msg_type == "request":
                request_msg = body
                break
        if request_msg is None:
            return
        peer = request_msg["avt_i"]
        demo_events.emit(
            "note",
            "V",
            ATT,
            title=f"Intercepted {peer}'s request to {victim}",
            note="the real " + victim + " never sees it",
            plain=f"Grabbed {peer}'s message",
            explain=f"the real {victim} never sees it",
        )

        # Step 3, as the victim: capture the requester and reply
        with state_lock:
            peer_cfg = scene.get(peer)
        img_peer = capture_appearance(AvatarConfig.from_dict(peer_cfg)) if peer_cfg else os.urandom(24)
        deliver(peer, "reply", victim, {"Img_i": img_peer.hex(), "HID_j": victim_hid, "avt_j": victim})
        demo_events.emit(
            "msg",
            "V",
            ATT,
            peer,
            "3 · Counterpart's capture",
            ["Img_i", "HID_j", "avt_j"],
            via="public channel",
            note=f"posing as {victim}",
            plain=f"3 · Replies as {victim}",
            explain=f"pretending to be {victim}",
        )

        # Step 5, as the victim: no sk_victim, no D3 key -> the proof is a guess
        auth1 = None
        while time.time() < deadline:
            try:
                msg_type, body = inbox.get(timeout=1)
            except queue.Empty:
                continue
            if msg_type == "auth1":
                auth1 = body
                break
        if auth1 is None:
            return
        demo_events.emit(
            "note",
            "V",
            ATT,
            title="Cannot open D3 or compute D6",
            note=f"needs {victim}'s session key and private key",
            plain="Stuck: no secrets",
            explain=f"can't open {victim}'s sealed fingerprint or finish the key exchange",
        )
        peer_hid = next((k for k, rec in load_db().items() if rec["avt_i"] == peer), None)
        pk_peer = ECCurveSim.deserialize_public_key(blockchain.retrieve(peer_hid))
        x7 = ECCurveSim.generate_private_key()
        D7 = ECCurveSim.point_to_bytes(ECCurveSim.derive_public_key(x7))
        D8 = ECCurveSim.derive_shared_secret(x7, pk_peer)
        guessed_D6 = os.urandom(32)
        guessed_FI = h(bytes.fromhex(request_msg["Img_j"]), os.urandom(NONCE_LEN))
        SK_guess = h(guessed_D6, D8)
        T5 = str(time.time())
        MS6 = h(peer, D8, SK_guess, guessed_FI, T5)
        deliver(peer, "auth2", victim, {"D7": D7.hex(), "MS6": MS6.hex(), "T5": T5})
        demo_events.emit(
            "msg",
            "V",
            ATT,
            peer,
            "5 · Prove first image",
            ["D7", "MS6", "T5"],
            via="public channel",
            note=f"posing as {victim} — MS6 is a guess",
            plain=f"5 · Fake proof as {victim}",
            explain="a guess — it doesn't have the secrets",
        )
    finally:
        hijacked.pop(victim, None)
        demo_events.emit(
            "attack",
            "V",
            ATT,
            title="Takeover over",
            note=f"messages flow to the real {victim} again",
            victim=victim,
            released=True,
            plain="Takeover over",
            explain=f"messages reach the real {victim} again",
        )


ATTACK_TITLES = {
    "clone": "Clone registration",
    "tamper": "Forged login",
    "stale": "Stale timestamp",
    "notify": "Forged notification",
    "replay": "Replayed login",
}

demo_events.install(app, load_db, find_record_by_avatar)


class _QuietPolls(logging.Filter):
    """Keeps the console log to protocol events: drops the demo's polling requests."""

    NOISY = (
        "/api/channel/recv",
        "/api/demo/",
        "/api/observer",
        "/api/scene",
        "/api/avatar.svg",
        "/api/ping",
        "/api/params",
        "/api/events",
    )

    def filter(self, record):
        msg = record.getMessage()
        return not any(p in msg for p in self.NOISY)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Scenario Server SS_j")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument(
        "--debug", action="store_true", help="Enable the Flask debugger (never on an untrusted network)"
    )
    parser.add_argument(
        "--verbose", action="store_true", help="Log every HTTP request, including the demo's polling"
    )
    args = parser.parse_args()

    local_ip = lan_ip()
    print("=" * 60)
    print("Starting Scenario Server (Laptop).")
    print(f"Server Identity: {SID_J}")
    print(f"Server Public Key PK_SSj loaded from {os.path.basename(SERVER_KEYS_FILE)}")
    print(f"Local IP for Mobile Client: {local_ip}:{args.port}")
    print("=" * 60)
    if not args.verbose:
        logging.getLogger("werkzeug").addFilter(_QuietPolls())
    serve(app, args.port, debug=args.debug)
