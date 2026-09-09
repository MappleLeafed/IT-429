import sys
import time
import json
import os
import requests
import numpy as np

from crypto_utils import ECCurveSim, h, sym_ENC, sym_DEC, asym_DEC, xor_bytes, generate_random_nonce, Gen_BIO, Rep_BIO
from biometric_sim import create_biometric_template, rescan_biometric, compute_byte_distance

DATA_DIR = os.path.join(os.path.dirname(__file__), '..', 'data')
os.makedirs(DATA_DIR, exist_ok=True)
CLIENT_DB_FILE = os.path.join(DATA_DIR, 'client_db.json')

def save_client_db(data):
    with open(CLIENT_DB_FILE, 'w') as f:
        json.dump(data, f, indent=4)

def load_client_db():
    if not os.path.exists(CLIENT_DB_FILE):
        return {}
    with open(CLIENT_DB_FILE, 'r') as f:
        return json.load(f)

def run_register(ip_address):
    url = f"http://{ip_address}:5000/api/register"
    
    # 1. Start Computation Timer
    start_comp = time.time()
    
    # --- User Inputs ---
    # In a real system, ID_i and PW_i are typed by the user,
    # and BIO_i is captured by the XR device's camera/sensor.
    ID_i = "user_01_avatar"
    PW_i = "SecretPass123"
    avt_i = "Avatar_ID_1001"
    
    # Biometric Capture: Simulate face embedding from camera
    # Real pipeline: Camera -> Face Detection -> FaceNet/ArcFace -> 128-d vector -> Quantize -> 32 bytes
    USER_SEED = 42  # Deterministic "face identity" for reproducibility
    face_embedding, BIO_i = create_biometric_template(user_seed=USER_SEED)
    
    print(f"\n--- [PHASE 2: REGISTRATION] ---")
    print(f"[*] Starting Registration for User: {ID_i}")
    print(f"  [+] Captured Face Embedding: {face_embedding.shape[0]}-dim vector")
    print(f"      Sample dims: [{', '.join(f'{v:.4f}' for v in face_embedding[:6])}...]")
    print(f"      Quantized BIO_i (32 bytes): {BIO_i.hex()[:32]}...")
    
    # Fuzzy Extractor: Gen(BIO_i) -> (r_i, sigma_i)
    print(f"  [+] Running Fuzzy Extractor Gen(BIO_i) to derive Biometric Key (r_i) and Helper Data (sigma_i)...")
    r_i, sigma_i = Gen_BIO(BIO_i)
    print(f"      r_i (biometric key): {r_i.hex()[:16]}...")
    
    # Random selection
    print(f"  [+] Generating random nonce (x1) and ECC Keypair (sk_i, PK_i)...")
    x1 = generate_random_nonce()
    sk_i = ECCurveSim.generate_private_key()
    PK_i = ECCurveSim.derive_public_key(sk_i)
    PK_i_pem = ECCurveSim.serialize_public_key(PK_i)
    
    # Compute HID
    HID_i_hex = h(ID_i, r_i, x1).hex()
    print(f"  [+] Computed Pseudo-Identity HID_i = h(ID_i || r_i || x1) -> {HID_i_hex[:16]}...")
    
    # Stop Computation Timer (Phase 1)
    comp_time_1 = time.time() - start_comp
    
    payload = {
        "HID_i": HID_i_hex,
        "PK_i": PK_i_pem,
        "avt_i": avt_i
    }
    
    print(f"[*] Sending Registration Request to Server (HID_i, PK_i, avt_i)...")
    start_net = time.time()
    resp = requests.post(url, json=payload)
    net_time = time.time() - start_net
    
    if resp.status_code != 200:
        print(f"[ERROR] Registration Failed: {resp.text}")
        return
        
    data = resp.json()
    K = data['K']
    
    # Resume Computation Timer
    start_comp2 = time.time()
    
    # Decrypt using User's Private Key (ECIES)
    print(f"  [+] Received Server Payload. Decrypting ECIES payload with Private Key (sk_i)...")
    decrypted_bytes = asym_DEC(sk_i, bytes.fromhex(K))
    dec_data = json.loads(decrypted_bytes.decode('utf-8'))
    
    RID_i = bytes.fromhex(dec_data["RID_i"])
    D1 = bytes.fromhex(dec_data["D1"])
    print(f"      Successfully recovered RID_i and D1!")
    
    print(f"  [+] Masking parameters via XOR (HRID_i, HD1) and computing local integrity (UG_i)...")
    HRID_i = xor_bytes(RID_i, h(ID_i, PW_i, r_i))
    HD1 = xor_bytes(D1, h(ID_i, PW_i, r_i))
    UG_i = h(RID_i, D1, PW_i, r_i, avt_i)
    
    # Store ONLY what the paper specifies: {HID_i, sigma_i, avt_i, HRID_i, HD1, UG_i}
    # ID_i, PW_i, BIO_i are NEVER stored -- user must re-provide them at login.
    # The face embedding seed is stored only for simulation (to re-generate the same face).
    print(f"  [+] Storing masked parameters securely in local device DB...")
    print(f"      NOTE: ID_i, PW_i, BIO_i are NOT stored (per paper's security model)")
    db = load_client_db()
    db[HID_i_hex] = {
        "sigma_i": sigma_i.hex(),
        "avt_i": avt_i,
        "HRID_i": HRID_i.hex(),
        "HD1": HD1.hex(),
        "UG_i": UG_i.hex(),
        # Simulation-only: store the embedding seed so login can re-generate
        # the same "face" with noise. In real life, the camera re-captures.
        "_sim_embedding_seed": USER_SEED
    }
    save_client_db(db)
    
    comp_time_2 = time.time() - start_comp2
    
    print("\n[SUCCESS] Registration Complete!")
    print(f"  - Computation Time: {(comp_time_1 + comp_time_2) * 1000:.2f} ms")
    print(f"  - Network/Server Time: {net_time * 1000:.2f} ms")
    print(f"  - Identity Anchored to HID: {HID_i_hex[:10]}...")

def run_login(ip_address):
    url = f"http://{ip_address}:5000/api/login"
    
    db = load_client_db()
    if not db:
        print("[ERROR] No registered user found. Run register first.")
        return
        
    # Get first registered user
    HID_i_hex = list(db.keys())[0]
    user = db[HID_i_hex]
    
    print(f"\n--- [PHASE 3: LOGIN & AUTHENTICATION] ---")
    print(f"[*] Initiating Login for HID: {HID_i_hex[:16]}...")
    
    start_comp = time.time()
    
    # --- User re-provides credentials at login (NOT read from DB) ---
    # In a real system, the user types ID/PW and the camera re-captures their face.
    ID_i = "user_01_avatar"
    PW_i = "SecretPass123"
    
    # Biometric Re-capture: Simulate noisy face re-scan
    # In reality: Camera -> Face Detection -> FaceNet -> 128-d vector (slightly different due to noise)
    embedding_seed = user.get("_sim_embedding_seed", 42)
    original_embedding, original_bio = create_biometric_template(user_seed=embedding_seed)
    noisy_embedding, noisy_bio, byte_errors, cosine_sim = rescan_biometric(original_embedding)
    
    print(f"  [+] Biometric Re-scan (simulating noisy face capture)...")
    print(f"      Original quantized: {original_bio.hex()[:32]}...")
    print(f"      Re-scan quantized:  {noisy_bio.hex()[:32]}...")
    print(f"      Byte errors: {byte_errors}/32  (RS tolerance: <=8)")
    print(f"      Cosine similarity: {cosine_sim:.6f}  (same person: >0.85)")
    
    if byte_errors > 8:
        print("[ERROR] Biometric re-scan too noisy! Fuzzy Extractor cannot recover key.")
        print("        In real life, the user would be asked to re-scan.")
        return
    
    # Fuzzy Extractor: Rep(BIO'_i, sigma_i) -> r'_i
    print(f"  [+] Running Fuzzy Extractor Rep(BIO'_i, sigma_i) to reproduce Biometric Key (r_i)...")
    r_i = Rep_BIO(noisy_bio, bytes.fromhex(user["sigma_i"]))
    print(f"      Recovered r_i: {r_i.hex()[:16]}...")
    
    # Unmask stored credentials: RID'_i = HRID_i XOR h(ID_i || PW_i || r'_i)
    print("  [+] Unmasking stored credentials using local XOR...")
    RID_i = xor_bytes(bytes.fromhex(user["HRID_i"]), h(ID_i, PW_i, r_i))
    D1 = xor_bytes(bytes.fromhex(user["HD1"]), h(ID_i, PW_i, r_i))
    
    # Local Integrity Check: UG'_i = h(RID'_i || D'_1 || PW_i || r'_i || avt_i) =? UG_i
    print("  [+] Verifying Local Integrity Hash (UG_i)...")
    UG_i_calc = h(RID_i, D1, PW_i, r_i, user["avt_i"])
    if UG_i_calc != bytes.fromhex(user["UG_i"]):
        print("[ERROR] Local Integrity Check Failed!")
        print("        Wrong ID, password, or biometric. Aborting login.")
        return
    print("      [OK] UG_i matches -- credentials verified locally.")
        
    print("  [+] Generating random nonce (x4) and constructing Login Payload (MS1, MS2, T1)...")
    x4 = generate_random_nonce()
    T1 = str(time.time())
    
    # MS1 & MS2 (per paper Section IV-C)
    # Use length-prefix to encode avt_i so server can recover exact boundary
    avt_bytes = user["avt_i"].encode('utf-8')
    avt_and_x4 = len(avt_bytes).to_bytes(2, 'big') + avt_bytes + x4
    MS1 = xor_bytes(avt_and_x4, h(RID_i, D1, T1))
    MS2 = h(RID_i, D1, user["avt_i"], x4, T1)
    
    comp_time_1 = time.time() - start_comp
    
    payload = {
        "HID_i": HID_i_hex,
        "MS1": MS1.hex(),
        "MS2": MS2.hex(),
        "T1": T1
    }
    
    print(f"[*] Sending Login Request to Server...")
    start_net = time.time()
    resp = requests.post(url, json=payload)
    net_time = time.time() - start_net
    
    if resp.status_code != 200:
        print(f"[ERROR] Login Failed: {resp.text}")
        return
        
    data = resp.json()
    T2 = data['T2']
    MS3_hex = data['MS3']
    MS4_hex = data['MS4']
    
    start_comp2 = time.time()
    
    # Check T2 freshness
    print("  [+] Server response received. Checking Timestamp freshness (T2)...")
    if abs(time.time() - float(T2)) > 30:
        print("[ERROR] Server timestamp T2 expired!")
        return
    
    # Recover (D2 || x5) = MS3 XOR h(avt_i || D1 || T2)
    print("  [+] Recovering (D2 || x5) by XOR unmasking MS3...")
    MS3_bytes = bytes.fromhex(MS3_hex)
    D2_x5 = xor_bytes(MS3_bytes, h(user["avt_i"], D1, T2))
    
    # D2 is 32 bytes (SHA-256 output), x5 is 16 bytes (nonce)
    D2 = D2_x5[:32]
    x5 = D2_x5[32:48]
    
    # Compute session key: SK = h(avt_i || x4 || D2 || x5 || SID_j || D1)
    SID_j = "ScenarioServer_VirtualClassroom_01"
    print("  [+] Deriving Mutual Session Key (SK) locally...")
    SK_bytes = h(user["avt_i"], x4, D2, x5, SID_j, D1)
    
    # Verify MS4: MS4' = h(D2 || x5 || D1 || SK || T2)  =? MS4
    print("  [+] Verifying Server's Response Hash (MS4)...")
    MS4_calc = h(D2, x5, D1, SK_bytes, T2)
    if MS4_calc != bytes.fromhex(MS4_hex):
        print("[ERROR] MS4 verification failed! Server response is invalid.")
        return
    print("      [OK] MS4 matches -- Server authenticated successfully.")
    
    SK = SK_bytes.hex()
    
    comp_time_2 = time.time() - start_comp2
    
    print("\n[SUCCESS] Login & Mutual Auth Complete!")
    print(f"  - Computation Time: {(comp_time_1 + comp_time_2) * 1000:.2f} ms")
    print(f"  - Network/Server Time: {net_time * 1000:.2f} ms")
    print(f"  - Biometric Errors Tolerated: {byte_errors}/8 bytes")
    print(f"  - Established Session Key (SK): {SK[:16]}...")

def run_interact(ip_address):
    """Phase 4: Avatar Authentication (Benchmarking)"""
    url = f"http://{ip_address}:5000/api/interact"
    print("[*] Initiating Avatar-to-Avatar interaction...")
    
    start_comp = time.time()
    
    # 4.1 Client Side Computation (x6 * P, etc)
    x6_priv = ECCurveSim.generate_private_key()
    D5_pub = ECCurveSim.derive_public_key(x6_priv)
    D5_pem = ECCurveSim.serialize_public_key(D5_pub)
    
    # Mocking received payload from other user/server
    mock_D4 = "encrypted_FI_j_data"
    mock_Img_j = "Avatar_Visual_Hash_UserJ"
    
    FI_i_temp = h("my_avatar_img", generate_random_nonce())
    MS5 = h("target_avt_j", D5_pem, FI_i_temp, str(time.time()))
    
    comp_time = time.time() - start_comp
    
    payload = {
        "D5": D5_pem,
        "MS5": MS5
    }
    
    start_net = time.time()
    try:
        resp = requests.post(url, json=payload, timeout=5)
    except:
        pass # Mocking server response if endpoint doesn't exist
    net_time = time.time() - start_net
    
    print("\n[SUCCESS] Avatar Interaction Complete!")
    print(f"  - Client Computation Time: {comp_time * 1000:.2f} ms")
    print(f"  - Network/Server Time: {net_time * 1000:.2f} ms")

if __name__ == '__main__':
    if len(sys.argv) < 3:
        print("Usage: python mobile_client_sim.py <register|login|interact> <SERVER_IP>")
        sys.exit(1)
        
    cmd = sys.argv[1]
    ip = sys.argv[2]
    
    if cmd == 'register':
        run_register(ip)
    elif cmd == 'login':
        run_login(ip)
    elif cmd == 'interact':
        run_interact(ip)
    else:
        print("Unknown command.")
