# MetaverseAuth

An implementation of **"Privacy-Preserving Avatar Authentication in the Metaverse via
First-Image Commitments"** (Chen, Xiong, Kumari, Li — *IEEE Internet of Things Journal*,
vol. 13, no. 5, March 2026).

A user's avatar is anchored to a **first-image commitment** `FI_i = h(Img_i || x3)`: the
scenario server captures the avatar's rendered appearance at registration and binds it to
a secret nonce. Later, avatars authenticate each other by proving the appearance they see
matches that commitment, and agree on a session key — while only `(HID_i, PK_i)` ever
reaches the blockchain.

## What is implemented

| Paper phase | Where | Status |
|---|---|---|
| IV-A Initialization (ECC keypair, public params) | `server.py` | done |
| IV-B User registration (fuzzy extractor, HID, FI commitment, blockchain upload) | `server.py`, `mobile_client_sim.py` | done |
| IV-C Login & mutual authentication (MS1–MS4, SK) | `server.py`, `mobile_client_sim.py` | done |
| IV-D Avatar-to-avatar authentication (D3–D8, MS5/MS6, SK_ij) | `server.py`, `mobile_client_sim.py` | done |
| VI Performance evaluation (Tables IV–VI, IX, Figs. 5–6) | `bench/` | done (energy, Tables VII–VIII, needs on-device measurement) |

Supporting simulations:
- **Biometrics** (`biometric_sim.py`): face embeddings (128-d) quantized to 32 bytes; a
  Reed-Solomon code-offset fuzzy extractor (`crypto_utils.Gen_BIO/Rep_BIO`) tolerates up
  to 10 byte errors. Genuine re-scans are rejected ~0.7% of the time, impostors never
  (`eval/biometric_roc.py`).
- **Avatars** (`avatar_sim.py`): parametric avatars (geometry, texture, shading,
  accessories) rendered to deterministic appearance bytes `Img_i`; `forge_appearance()`
  models deepfake reconstructions.
- **Blockchain** (`blockchain_sim.py`): an append-only JSON ledger of `HID -> PK`.

## Layout

```
src/
  config.py            shared constants (SID_j, nonce size, time windows, data dir)
  crypto_utils.py      h(), masking, fuzzy extractor, AES-GCM, ECIES, EC helpers
  biometric_sim.py     simulated face capture and noisy re-scan
  avatar_sim.py        avatar model and appearance capture
  blockchain_sim.py    simulated ledger
  server.py            Scenario Server SS_j (Flask)
  mobile_client_sim.py user device SD_i (CLI)
  reset_state.py       wipe databases, ledger and server keys
tests/                 pytest suite (45 tests: primitives, every phase, attack cases)
bench/                 Section VI evaluation scripts
eval/biometric_roc.py  fuzzy-extractor FRR/FAR calibration
data/                  runtime state (git-ignored)
```

## Setup

```bash
python -m venv venv
venv\Scripts\activate          # Windows;  source venv/bin/activate elsewhere
pip install -r requirements.txt
```

## Running the protocol

Start the scenario server (it prints the LAN address for a phone client):

```bash
python src/server.py
```

In another terminal, register two users. The server address is `IP` or `IP:PORT`.

```bash
python src/mobile_client_sim.py register 127.0.0.1 --user alice --id alice --pw pa --avatar AvtA --bio-seed 1
python src/mobile_client_sim.py register 127.0.0.1 --user bob --id bob --pw pb --avatar AvtB --bio-seed 2
```

Log in (Phase IV-C):

```bash
python src/mobile_client_sim.py login 127.0.0.1 --user alice --id alice --pw pa
```

Avatar-to-avatar authentication (Phase IV-D) runs as two processes. Bob listens:

```bash
python src/mobile_client_sim.py interact 127.0.0.1 --user bob --id bob --pw pb --listen
```

Alice initiates:

```bash
python src/mobile_client_sim.py interact 127.0.0.1 --user alice --id alice --pw pa --peer AvtB
```

Both sides print the same `SK_ij` prefix on success. `interact` logs in first, so it
needs the same credentials as `login`.

Client options: `--user` (local profile name, never sent), `--id`, `--pw`, `--avatar`
(avatar name `avt_i`), `--avatar-seed` (avatar design), `--bio-seed` (simulated face; at
login, pass a different one to simulate an impostor). Server options: `--port`, `--debug`.

Start over with `python src/reset_state.py` (`--keep-keys` keeps the server keypair).

## Tests

```bash
python -m pytest
```

The suite runs a real server in-process against a temporary data directory
(`METAVERSE_AUTH_DATA_DIR`). Besides the happy paths it checks the Section V claims:
replayed, tampered and stale login messages; wrong password or biometric; clone (Sybil)
registration; unlinkability of login messages; a deepfake avatar in the scene; an
attacker who controls the channel and a perfect visual clone of the peer; forged
notifications; and MS5 replay.

## Performance evaluation

```bash
python bench/primitives.py --label laptop      # Table IV
python bench/protocol.py --label laptop        # Table V (measured) + message/storage samples
python bench/comm_cost.py                      # Table VI, memory (Table IX style)
python bench/plots.py --label laptop           # Figs. 5 and 6
python eval/biometric_roc.py                   # fuzzy-extractor calibration
```

Output goes to `bench/results/` (git-ignored). Use a different `--label` per device,
e.g. `phone-termux` when running the client side on Android via Termux.

Reference results on a laptop:

| | This implementation | Paper |
|---|---|---|
| Login computation, paper's op model (user Tf+8Th / server 6Th) | 0.36 / 0.011 ms | 21.05 / 0.022 ms |
| Login communication (paper size model) | 1312 bits | 1312 bits |
| Login communication (actual binary fields) | 1296 bits | — |
| Avatar authentication computation per side | ~0.6 ms | not reported |

The paper measured the user side on an Android phone; our primitives run on OpenSSL on a
laptop, so absolute times are ~50× lower. The comparison that carries over is relative:
the scheme's cost is dominated by one fuzzy-extractor reproduction and a handful of
hashes, with no pairings. Measured server login time (~8 ms) is dominated by JSON-file
storage I/O, not cryptography.

## Deviations from the paper

Where the paper is ambiguous or where a literal reading is insecure, we chose as follows.

| Topic | Paper | This implementation | Why |
|---|---|---|---|
| XOR masking of values longer than one digest (MS1, MS3) | `(D2 ‖ x5) ⊕ h(...)` with a 256-bit h | `h` expanded in counter mode to the value's length | A 256-bit mask over 416 bits leaves `x5` in the clear; the original code did exactly that |
| Which `x3` goes in D3/D4 | `D3 = ENC(FI_i, x3)`, `D4 = ENC(FI_j, x3)` | `D3 = ENC_SKj(FI_i ‖ x3_j)`, `D4 = ENC_SKi(FI_j ‖ x3_i)` | The only reading where each side can recompute its own commitment from the image the peer captured and the peer can check it |
| Server identifying the user at login | `MSG1 = {MS1, MS2, T1}`, lookup unspecified | Server trial-unmasks MS1 against each record and checks MS2 | Sending HID_i would make every login linkable; cost is 3 hashes per stored user |
| User's private key `sk_i` | Not in the device's stored values | Stored encrypted under a key derived from `(ID_i, PW_i, r_i)` | Phase IV-D needs `D8 = D7 · sk_i` |
| Avatar-interaction notification to SS_j | Unauthenticated | Carries `h(SK_Ui-SSj ‖ "notify" ‖ avt_i ‖ avt_j ‖ T)` | Stops anyone from triggering D3/D4 issuance for arbitrary pairs |
| Public channel for avatar messages | Direct avatar-to-avatar | Relay mailbox on SS_j, deliberately unauthenticated | Simulates a Dolev-Yao network in one deployment |
| Replay protection | Timestamps only | Timestamps plus caches of accepted MS2 (server) and MS5 (responder) | Within the window, a replayed message would otherwise pass |
| Clone-registration check | `(avt_i, HID_i)` vs local DB and blockchain | `avt_i` vs local DB, `HID_i` vs both | The blockchain stores only `(HID_i, PK_i)` |
| Nonce size | 160 bits in the cost model | 160 bits | — |

## Known limitations

- Public keys travel and are stored as PEM text (the ledger entry is 1680 bits instead of
  576 under the paper's model); compressed points would close the gap.
- In Phase IV-D the responder gets no key confirmation from the initiator, so it cannot
  tell whether the initiator accepted (as specified in the paper).
- Energy measurement (Tables VII–VIII) requires running the client on a phone with a
  power monitor such as the Ampere app.
- The server keeps the scene and mailboxes in memory; restart clears them.
