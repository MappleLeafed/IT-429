import time
import json
import os
import socket
from flask import Flask, jsonify, request, render_template

from crypto_utils import ECCurveSim, h, sym_ENC, sym_DEC, asym_ENC, xor_bytes, generate_random_nonce
from blockchain_sim import BlockchainSim

app = Flask(__name__)

# ---------------------------------------------------------
# Scenario Server (SS_j) State and DB
# ---------------------------------------------------------
SID_j = "ScenarioServer_VirtualClassroom_01"
# Master Keys for this Scenario Server
sk_SSj = "server_master_secret_key_999" # In a real implementation, this is securely generated/stored
PK_SSj = "server_public_key_derived"

DATA_DIR = os.path.join(os.path.dirname(__file__), '..', 'data')
os.makedirs(DATA_DIR, exist_ok=True)
LOCAL_DB_FILE = os.path.join(DATA_DIR, 'server_db.json')
blockchain = BlockchainSim()

def load_db():
    if not os.path.exists(LOCAL_DB_FILE):
        return {}
    with open(LOCAL_DB_FILE, 'r') as f:
        return json.load(f)

def save_db(data):
    with open(LOCAL_DB_FILE, 'w') as f:
        json.dump(data, f, indent=4)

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

@app.route('/api/register', methods=['POST'])
def register():
    """
    Phase 2: User Registration
    Receives: {HID_i, PK_i, avt_i}
    """
    req = request.json
    HID_i = req.get('HID_i')
    PK_i_pem = req.get('PK_i')
    avt_i = req.get('avt_i')
    
    print(f"\n[SERVER] --- Received Registration Request for HID: {HID_i[:16]}... ---")
    
    # In the paper, Img_i is captured directly from XR session. We'll mock it here.
    Img_i = req.get('Img_i', f"MOCK_IMG_DATA_FOR_{avt_i}")
    
    db = load_db()
    if HID_i in db:
        print("[SERVER] [ERROR] Avatar/Identity already registered locally.")
        return jsonify({"error": "Avatar/Identity already registered locally"}), 400
        
    if blockchain.retrieve(HID_i) is not None:
        print("[SERVER] [ERROR] Identity already anchored on Blockchain.")
        return jsonify({"error": "Identity already anchored on Blockchain"}), 400
        
    print("  [SERVER] [+] Generating nonces (x2, x3) and computing Server Identifiers (RID_i, D1)...")
    # Generate nonces
    x2 = generate_random_nonce()
    x3 = generate_random_nonce()
    
    # Compute
    RID_i = h(avt_i, SID_j, sk_SSj)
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
    # Check Timestamp freshness (assume valid if within 30 seconds)
    if abs(time.time() - float(T1)) > 30:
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
    # Recover avt_i || x4
    # MS1 = (avt_i || x4) XOR h(RID_i || D1 || T1)
    # Convert incoming hex to bytes
    MS1_bytes = bytes.fromhex(MS1)
    mask = h(RID_i, D1, str(T1))
    avt_and_x4 = xor_bytes(MS1_bytes, mask)
    
    # Parse avt_i and x4 using length-prefix encoding
    # Format: [2-byte big-endian avt_len][avt_bytes][x4_bytes]
    avt_len = int.from_bytes(avt_and_x4[:2], 'big')
    avt_i_recovered = avt_and_x4[2:2+avt_len].decode('utf-8', errors='replace')
    x4_recovered = avt_and_x4[2+avt_len:2+avt_len+16]  # x4 is always 16 bytes (generate_random_nonce)
    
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
    D2 = h(avt_i, SID_j, x5)
    T2 = str(time.time())
    
    print("  [SERVER] [+] Constructing Challenge Response (MS3, MS4) and Session Key (SK)...")
    # D2 is 32 bytes (SHA-256 output), x5 is 16 bytes (nonce) -- both fixed size
    D2_x5 = D2 + x5  # 48 bytes total
    MS3_bytes = xor_bytes(D2_x5, h(avt_i, D1, T2))
    
    # SK = h(avt_i || x4 || D2 || x5 || SID_j || D1)
    SK_Ui_SSj = h(avt_i, x4_recovered, D2, x5, SID_j, D1)
    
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
    local_ip = get_local_ip()
    print("="*60)
    print(f"Starting Scenario Server (Laptop).")
    print(f"Server Identity: {SID_j}")
    print(f"Local IP for Mobile Client: {local_ip}")
    print("="*60)
    app.run(host='0.0.0.0', port=5000, debug=True)
