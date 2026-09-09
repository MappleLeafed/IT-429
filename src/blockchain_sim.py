import json
import os

DATA_DIR = os.path.join(os.path.dirname(__file__), '..', 'data')
os.makedirs(DATA_DIR, exist_ok=True)
BLOCKCHAIN_FILE = os.path.join(DATA_DIR, 'blockchain.json')

class BlockchainSim:
    """
    Simulates a public ledger/blockchain storing {HID_i, PK_i}.
    This avoids SPoF and ensures auditability.
    """
    def __init__(self):
        if not os.path.exists(BLOCKCHAIN_FILE):
            with open(BLOCKCHAIN_FILE, 'w') as f:
                json.dump({}, f)

    def upload(self, HID_i, PK_i):
        """Uploads the Pseudo-Identity and Public Key to the blockchain."""
        with open(BLOCKCHAIN_FILE, 'r') as f:
            data = json.load(f)
        
        if HID_i in data:
            raise ValueError(f"Blockchain Immutability Error: HID {HID_i} is already anchored.")
            
        data[HID_i] = PK_i
        
        with open(BLOCKCHAIN_FILE, 'w') as f:
            json.dump(data, f)
            
        return True, "Uploaded to blockchain successfully."

    def retrieve(self, hid):
        """Retrieves a Public Key from the blockchain using an HID."""
        with open(BLOCKCHAIN_FILE, 'r') as f:
            data = json.load(f)
            
        return data.get(hid, None)
