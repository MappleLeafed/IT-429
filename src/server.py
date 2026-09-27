import argparse
import time
import json
import os
import socket
from flask import Flask, jsonify, request, render_template

from config import SID_J, DEFAULT_PORT, NONCE_LEN, TS_WINDOW, DATA_DIR
from crypto_utils import ECCurveSim, h, mask, asym_ENC, generate_random_nonce
from blockchain_sim import BlockchainSim
from avatar_sim import AvatarConfig, capture_appearance

app = Flask(__name__)

# ---------------------------------------------------------
# Scenario Server (SS_j) State and DB
# ---------------------------------------------------------
LOCAL_DB_FILE = os.path.join(DATA_DIR, 'server_db.json')
SERVER_KEYS_FILE = os.path.join(DATA_DIR, 'server_keys.pem')
blockchain = BlockchainSim()

def load_db():
    if not os.path.exists(LOCAL_DB_FILE):
        return {}
    with open(LOCAL_DB_FILE, 'r') as f:
        return json.load(f)

def save_db(data):
    with open(LOCAL_DB_FILE, 'w') as f:
        json.dump(data, f, indent=4)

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
    Receives: {HID_i, MS1, MS2, T1}
    """
    req = request.json
    HID_i = req.get('HID_i')
    MS1 = req.get('MS1')
    MS2 = req.get('MS2')
    T1 = req.get('T1')

    print(f"\n[SERVER] --- Received Login Request for HID: {HID_i[:16]}... ---")

    print("  [SERVER] [+] Checking Timestamp freshness (T1)...")
    if abs(time.time() - float(T1)) > TS_WINDOW:
        print("[SERVER] [ERROR] Timestamp expired.")
        return jsonify({"error": "Timestamp expired"}), 401

    db = load_db()
    if HID_i not in db:
        print("[SERVER] [ERROR] User not found.")
        return jsonify({"error": "User not found"}), 404

    user_record = db[HID_i]
    RID_i = bytes.fromhex(user_record["RID_i"])
    D1 = bytes.fromhex(user_record["D1"])
    avt_i = user_record["avt_i"]

    print("  [SERVER] [+] Recovering avatar payload (avt_i || x4) by XOR unmasking MS1...")
    # (avt_i || x4) = MS1 XOR h(RID_i || D1 || T1)
    avt_and_x4 = mask(bytes.fromhex(MS1), RID_i, D1, str(T1))

    # Parse avt_i and x4 using length-prefix encoding
    # Format: [2-byte big-endian avt_len][avt_bytes][x4_bytes]
    avt_len = int.from_bytes(avt_and_x4[:2], 'big')
    avt_i_recovered = avt_and_x4[2:2+avt_len].decode('utf-8', errors='replace')
    x4_recovered = avt_and_x4[2+avt_len:2+avt_len+NONCE_LEN]

    print(f"      Recovered avt_i: {avt_i_recovered}")
    print(f"      Recovered x4: {x4_recovered.hex()[:16]}...")

    # Verify MS2: MS2' = h(RID_i || D1 || avt'_i || x'_4 || T1) =? MS2
    print("  [SERVER] [+] Computing MS2 internally and verifying against client's MS2...")
    MS2_calc = h(RID_i, D1, avt_i_recovered, x4_recovered, str(T1))
    MS2_received = bytes.fromhex(MS2)

    if MS2_calc != MS2_received:
        print("[SERVER] [ERROR] MS2 verification failed! Client authentication rejected.")
        return jsonify({"error": "Authentication failed (MS2 mismatch)"}), 401
    print("      [OK] MS2 verified -- Client authenticated successfully.")

    # Verify recovered avatar matches stored record
    if avt_i_recovered != avt_i:
        print(f"[SERVER] [ERROR] Avatar mismatch! Expected: {avt_i}, Got: {avt_i_recovered}")
        return jsonify({"error": "Avatar identity mismatch"}), 401

    print("  [SERVER] [+] Generating server nonce (x5) and timestamp (T2)...")
    x5 = generate_random_nonce()
    D2 = h(avt_i, SID_J, x5)
    T2 = str(time.time())

    print("  [SERVER] [+] Constructing Challenge Response (MS3, MS4) and Session Key (SK)...")
    # MS3 = (D2 || x5) XOR h(avt_i || D1 || T2); D2 is 32 bytes, x5 is NONCE_LEN bytes
    MS3_bytes = mask(D2 + x5, avt_i, D1, T2)

    # SK = h(avt_i || x4 || D2 || x5 || SID_j || D1)
    SK_Ui_SSj = h(avt_i, x4_recovered, D2, x5, SID_J, D1)

    # MS4 = h(D2 || x5 || D1 || SK || T2)
    MS4_bytes = h(D2, x5, D1, SK_Ui_SSj, T2)

    print(f"      Session Key (SK): {SK_Ui_SSj.hex()[:16]}...")
    print("  [SERVER] [*] Login Accepted. Sending response to client.")
    return jsonify({
        "MS3": MS3_bytes.hex(),
        "MS4": MS4_bytes.hex(),
        "T2": T2
    })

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
