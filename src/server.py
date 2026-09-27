import argparse
import hmac
import time
import json
import os
import socket
import threading
from flask import Flask, jsonify, request, render_template

from config import SID_J, DEFAULT_PORT, NONCE_LEN, TS_WINDOW, SESSION_TTL, DATA_DIR
from crypto_utils import ECCurveSim, h, mask, sym_ENC, asym_ENC, generate_random_nonce
from blockchain_sim import BlockchainSim
from avatar_sim import AvatarConfig, capture_appearance

app = Flask(__name__)

# ---------------------------------------------------------
# Scenario Server (SS_j) State and DB
# ---------------------------------------------------------
LOCAL_DB_FILE = os.path.join(DATA_DIR, 'server_db.json')
SERVER_KEYS_FILE = os.path.join(DATA_DIR, 'server_keys.pem')
SESSIONS_FILE = os.path.join(DATA_DIR, 'server_sessions.json')
blockchain = BlockchainSim()

# Replay cache: MS2 (hex) -> time after which it can no longer pass the freshness check
seen_login_msgs = {}

def load_db():
    if not os.path.exists(LOCAL_DB_FILE):
        return {}
    with open(LOCAL_DB_FILE, 'r') as f:
        return json.load(f)

def save_db(data):
    with open(LOCAL_DB_FILE, 'w') as f:
        json.dump(data, f, indent=4)

def load_sessions():
    if not os.path.exists(SESSIONS_FILE):
        return {}
    with open(SESSIONS_FILE, 'r') as f:
        sessions = json.load(f)
    now = time.time()
    return {avt: s for avt, s in sessions.items() if s["expires"] > now}

def save_session(avt_i, SK):
    """Records SK_Ui-SSj for the avatar; the avatar authentication phase encrypts under it."""
    sessions = load_sessions()
    sessions[avt_i] = {"SK": SK.hex(), "expires": time.time() + SESSION_TTL}
    with open(SESSIONS_FILE, 'w') as f:
        json.dump(sessions, f, indent=4)

def is_replay(MS2_hex, T1):
    """True if this exact login message was already accepted within its freshness window."""
    now = time.time()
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
        avt_len = int.from_bytes(avt_and_x4[:2], 'big')
        if 2 + avt_len + NONCE_LEN != len(avt_and_x4):
            continue
        try:
            avt_i = avt_and_x4[2:2 + avt_len].decode('utf-8')
        except UnicodeDecodeError:
            continue
        x4 = avt_and_x4[2 + avt_len:]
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
        with open(SERVER_KEYS_FILE, 'rb') as f:
            return ECCurveSim.deserialize_private_key(f.read())
    sk = ECCurveSim.generate_private_key()
    with open(SERVER_KEYS_FILE, 'wb') as f:
        f.write(ECCurveSim.serialize_private_key(sk))
    return sk

sk_SSj_key = load_or_create_server_keys()
sk_SSj = ECCurveSim.private_scalar_bytes(sk_SSj_key)
PK_SSj = ECCurveSim.serialize_public_key(ECCurveSim.derive_public_key(sk_SSj_key))

def get_local_ip():
    """Retrieves the local IP address of this machine on the network."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"

# ---------------------------------------------------------
# Endpoints
# ---------------------------------------------------------

@app.route('/', methods=['GET'])
def index():
    return render_template('index.html')

@app.route('/api/ping', methods=['GET'])
def ping():
    return jsonify({"status": "success", "message": "Connected to Scenario Server!"})

@app.route('/api/params', methods=['GET'])
def params():
    """
    Public system parameters {Ep, q, G, P, PK_SSj, SID_j, h(.)} published after initialization.
    """
    return jsonify({
        "server_time": time.time(),
        "curve": "secp256r1",
        "hash": "sha256",
        "SID_j": SID_J,
        "PK_SSj": PK_SSj
    })

@app.route('/api/register', methods=['POST'])
def register():
    """
    Phase 2: User Registration
    Receives: {HID_i, PK_i, avt_i, avatar} over the (assumed) secure registration channel.
    `avatar` is the avatar as presented in the XR registration session; SS_j
    captures Img_i from it itself rather than trusting client-supplied bytes.
    """
    req = request.json or {}
    HID_i = req.get('HID_i')
    PK_i_pem = req.get('PK_i')
    avt_i = req.get('avt_i')
    if not all(isinstance(v, str) and v for v in (HID_i, PK_i_pem, avt_i)):
        return jsonify({"error": "Missing HID_i, PK_i or avt_i"}), 400

    print(f"\n[SERVER] --- Received Registration Request for HID: {HID_i[:16]}... ---")

    try:
        avatar = AvatarConfig.from_dict(req.get('avatar') or {})
        ECCurveSim.deserialize_public_key(PK_i_pem)
    except ValueError as e:
        print(f"[SERVER] [ERROR] {e}")
        return jsonify({"error": str(e)}), 400

    # Uniqueness of (avt_i, HID_i) against local records and the blockchain.
    # The blockchain only holds (HID_i, PK_i), so avt_i can only be checked locally.
    db = load_db()
    if HID_i in db or any(rec["avt_i"] == avt_i for rec in db.values()):
        print("[SERVER] [ERROR] Avatar/Identity already registered locally.")
        return jsonify({"error": "Avatar/Identity already registered locally"}), 409

    if blockchain.retrieve(HID_i) is not None:
        print("[SERVER] [ERROR] Identity already anchored on Blockchain.")
        return jsonify({"error": "Identity already anchored on Blockchain"}), 409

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

    print("  [SERVER] [+] Storing credentials locally and uploading (HID_i, PK_i) to Blockchain...")
    # Store locally
    db[HID_i] = {
        "avt_i": avt_i,
        "RID_i": RID_i.hex(),
        "D1": D1.hex(),
        "FI_i": FI_i.hex(),
        "x3": x3.hex()
    }
    save_db(db)

    # Upload to Blockchain
    blockchain.upload(HID_i, PK_i_pem)

    # Encrypt (RID_i, D1) with User's Public Key using ECIES
    print("  [SERVER] [+] Encrypting (RID_i, D1) with User's Public Key using true ECIES...")
    K = asym_ENC(PK_i_pem, json.dumps({"RID_i": RID_i.hex(), "D1": D1.hex()}).encode('utf-8')).hex()

    print("  [SERVER] [*] Registration Complete. Sending encrypted payload back to client.")
    return jsonify({
        "K": K
    })

@app.route('/api/login', methods=['POST'])
def login():
    """
    Phase 3: Login & Authentication
    Receives: {MS1, MS2, T1} -- exactly the paper's MSG1, with no plaintext identifier.
    """
    req = request.json or {}
    try:
        MS1_bytes = bytes.fromhex(req['MS1'])
        MS2_bytes = bytes.fromhex(req['MS2'])
        T1 = str(req['T1'])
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
    print(f"      Session Key (SK): {SK_Ui_SSj.hex()[:16]}...")
    print("  [SERVER] [*] Login Accepted. Sending response to client.")
    return jsonify({
        "MS3": MS3_bytes.hex(),
        "MS4": MS4_bytes.hex(),
        "T2": T2
    })

# ---------------------------------------------------------
# Phase 4 support: the shared virtual scene and the public channel
# ---------------------------------------------------------
# Neither is authenticated: the scene is whatever each client renders, and the
# channel is a Dolev-Yao network the adversary can read, inject into and
# replay on. All security comes from the protocol messages themselves.
state_lock = threading.Lock()
scene = {}       # avt -> avatar config as currently rendered in the scene
mailboxes = {}   # avt -> list of {"type", "from", "body", "at"}

def deliver(to, msg_type, sender, body):
    with state_lock:
        mailboxes.setdefault(to, []).append(
            {"type": msg_type, "from": sender, "body": body, "at": time.time()})

@app.route('/api/scene/<avt>', methods=['PUT'])
def scene_render(avt):
    """A client renders an avatar under the name `avt` (no authentication, as in a real scene)."""
    try:
        config = AvatarConfig.from_dict(request.json or {})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    with state_lock:
        scene[avt] = config.to_dict()
    return jsonify({"status": "rendered"})

@app.route('/api/scene/<avt>', methods=['DELETE'])
def scene_leave(avt):
    """The avatar leaves the scene."""
    with state_lock:
        scene.pop(avt, None)
    return jsonify({"status": "left"})

@app.route('/api/scene/<avt>', methods=['GET'])
def scene_view(avt):
    """What any observer sees when looking at avatar `avt` in the scene."""
    with state_lock:
        config = scene.get(avt)
    if config is None:
        return jsonify({"error": "Avatar not in scene"}), 404
    return jsonify(config)

@app.route('/api/channel/send', methods=['POST'])
def channel_send():
    req = request.json or {}
    if not all(isinstance(req.get(k), str) for k in ("to", "from", "type")):
        return jsonify({"error": "Malformed message"}), 400
    deliver(req["to"], req["type"], req["from"], req.get("body"))
    return jsonify({"status": "sent"})

@app.route('/api/channel/recv', methods=['GET'])
def channel_recv():
    """Pops the oldest message of `type` for `to` that arrived after `since`."""
    to, msg_type = request.args.get('to'), request.args.get('type')
    since = float(request.args.get('since', 0))
    with state_lock:
        box = mailboxes.get(to, [])
        for i, msg in enumerate(box):
            if msg["type"] == msg_type and msg["at"] >= since:
                return jsonify(box.pop(i))
    return jsonify({}), 204

@app.route('/api/blockchain/<HID>', methods=['GET'])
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

@app.route('/api/interact/notify', methods=['POST'])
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
        avt_i, avt_j = str(req['avt_i']), str(req['avt_j'])
        T = str(req['T'])
        tag = bytes.fromhex(req['tag'])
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

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description="Scenario Server SS_j")
    parser.add_argument('--port', type=int, default=DEFAULT_PORT)
    parser.add_argument('--debug', action='store_true',
                        help="Enable the Flask debugger (never on an untrusted network)")
    args = parser.parse_args()

    local_ip = get_local_ip()
    print("="*60)
    print(f"Starting Scenario Server (Laptop).")
    print(f"Server Identity: {SID_J}")
    print(f"Server Public Key PK_SSj loaded from {os.path.basename(SERVER_KEYS_FILE)}")
    print(f"Local IP for Mobile Client: {local_ip}:{args.port}")
    print("="*60)
    app.run(host='0.0.0.0', port=args.port, debug=args.debug)
