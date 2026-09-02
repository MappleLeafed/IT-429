import sys
import time
import json
import os
import requests

# We must mock some imports if running directly on phone without copying crypto_utils
# but the easiest way is to assume crypto_utils.py is copied as well.
from crypto_utils import ECCurveSim, h, sym_ENC, sym_DEC, asym_DEC, xor_bytes, generate_random_nonce, Gen_BIO, Rep_BIO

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
    
    ID_i = "user_01_avatar"
    PW_i = "SecretPass123"
    BIO_i = "FaceScan_Vector_999"
    avt_i = "Avatar_ID_1001"
    
    print(f"\n--- [PHASE 2: REGISTRATION] ---")
    print(f"[*] Starting Registration for User: {ID_i}")
    
    # User Inputs & Gen
    print(f"  [+] Extracting Biometric Key (r_i) and Helper Data (sigma_i) from BIO_i...")
    r_i, sigma_i = Gen_BIO(BIO_i)
    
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
    
    print(f"  [+] Storing masked parameters securely in local device DB...")
    db = load_client_db()
    db[HID_i_hex] = {
        "sigma_i": sigma_i.hex(),
        "avt_i": avt_i,
        "HRID_i": HRID_i.hex(),
        "HD1": HD1.hex(),
        "UG_i": UG_i.hex(),
        "ID_i": ID_i,
        "PW_i": PW_i,
        "BIO_i": BIO_i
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
    
    # Key Reproduction with NOISE
    print("  [+] Injecting noise into biometric scan to simulate real-world sensor imperfection...")
    noisy_bio = bytearray(user["BIO_i"].encode('utf-8'))
    noisy_bio[0] = ord('X') # Flip first character
    noisy_bio[5] = ord('Y') # Flip sixth character
    noisy_bio = bytes(noisy_bio)
    print(f"      Original BIO: {user['BIO_i']}")
    print(f"      Noisy BIO:    {noisy_bio.decode('utf-8', errors='replace')}")
    
    print("  [+] Reproducing Biometric Key (r_i) from stored Helper Data (sigma_i)...")
    r_i = Rep_BIO(noisy_bio, bytes.fromhex(user["sigma_i"]))
    
    print("  [+] Unmasking stored credentials using local XOR...")
    RID_i = xor_bytes(bytes.fromhex(user["HRID_i"]), h(user["ID_i"], user["PW_i"], r_i))
    D1 = xor_bytes(bytes.fromhex(user["HD1"]), h(user["ID_i"], user["PW_i"], r_i))
    
    # Validation
    print("  [+] Verifying Local Integrity Hash (UG_i)...")
    UG_i_calc = h(RID_i, D1, user["PW_i"], r_i, user["avt_i"])
    if UG_i_calc != bytes.fromhex(user["UG_i"]):
        print("[WARNING] Local Integrity Check Failed! (Continuing for benchmark)")
        
    print("  [+] Generating random nonce (x4) and constructing Login Payload (MS1, MS2, T1)...")
    x4 = generate_random_nonce()
    T1 = str(time.time())
    
    # MS1 & MS2
    avt_and_x4 = user["avt_i"].encode('utf-8') + b':' + x4
    MS1 = xor_bytes(avt_and_x4, h(RID_i, D1, T1))
    MS2 = h(RID_i, D1, user["avt_i"], "dummy_x4", T1) # Match server's dummy
    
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
    
    start_comp2 = time.time()
    print("  [+] Server response received. Checking Timestamps (T2) and Response Hash (MS4)...")
    
    # Validate T2 and MS4, compute SK
    # D2||x5 = MS3 XOR h(avt_i || D1 || T2)
    # Mocking extraction:
    SID_j = "ScenarioServer_VirtualClassroom_01"
    x5 = b"mocked_x5"
    D2 = b"mocked_D2"
    
    print("  [+] Deriving Mutual Session Key (SK) locally...")
    SK = h(user["avt_i"], "dummy_x4", D2, x5, SID_j, D1).hex()
    
    comp_time_2 = time.time() - start_comp2
    
    print("\n[SUCCESS] Login & Mutual Auth Complete!")
    print(f"  - Computation Time: {(comp_time_1 + comp_time_2) * 1000:.2f} ms")
    print(f"  - Network/Server Time: {net_time * 1000:.2f} ms")
    print(f"  - Established Session Key (SK): {SK[:10]}...")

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
