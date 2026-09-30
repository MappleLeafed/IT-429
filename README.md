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
| VI Performance evaluation (Tables III–IX, Figs. 5–6) | `bench/` | done |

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
  device_app.py        demo: one user's device (web UI over mobile_client_sim)
  demo_events.py       demo: turns server traffic into animated protocol events
  avatar_render.py     demo: draws avatars as SVG
  serve.py             runs the web apps (waitress, keep-alive)
  templates/           console (index.html) and device page (device.html)
run_demo.py            starts the demo (one laptop, or --role server / devices)
tools/demo_check.py    headless end-to-end check of the demo
tests/                 pytest suite (45 tests: primitives, every phase, attack cases)
bench/                 Section VI evaluation scripts
eval/biometric_roc.py  fuzzy-extractor FRR/FAR calibration
data/                  runtime state (git-ignored)
```

## Quick start (Windows)

All commands are run from the project folder in PowerShell or Command Prompt. They call
`venv\Scripts\python` directly, so the virtual environment never needs to be activated
(activation is often blocked by PowerShell's script execution policy).

> **macOS / Linux:** use `venv/bin/python` instead of `venv\Scripts\python`, and forward
> slashes in paths.

### 1. One-time setup

```bash
cd "C:\path\to\IT-429"
```

```bash
python -m venv venv
```

```bash
venv\Scripts\python -m pip install -r requirements.txt
```

Clear any state left over from an older version of the code:

```bash
venv\Scripts\python src\reset_state.py
```

### 2. Start the server (terminal 1)

```bash
venv\Scripts\python src\server.py
```

Leave it running. It prints the laptop's LAN IP, which a phone on the same Wi-Fi can use.
Options: `--port` (default 5000), `--debug`.

### 3. Register two users (terminal 2)

The server address is `IP` or `IP:PORT`.

```bash
venv\Scripts\python src\mobile_client_sim.py register 127.0.0.1 --user alice --id alice --pw pa --avatar AvtA --bio-seed 1
```

```bash
venv\Scripts\python src\mobile_client_sim.py register 127.0.0.1 --user bob --id bob --pw pb --avatar AvtB --bio-seed 2
```

### 4. Login and mutual authentication (Phase IV-C)

```bash
venv\Scripts\python src\mobile_client_sim.py login 127.0.0.1 --user alice --id alice --pw pa
```

To see a failure, try `--pw wrong` (wrong password) or `--bio-seed 7` (someone else's face).

### 5. Avatar-to-avatar authentication (Phase IV-D)

This needs two terminals running together.

**Terminal 2** — Bob waits for a request:

```bash
venv\Scripts\python src\mobile_client_sim.py interact 127.0.0.1 --user bob --id bob --pw pb --listen
```

**Terminal 3** — Alice starts the interaction (within 30 seconds of Bob starting):

```bash
venv\Scripts\python src\mobile_client_sim.py interact 127.0.0.1 --user alice --id alice --pw pa --peer AvtB
```

Both windows print `[SUCCESS]` and the same `SK_ij` value. `interact` logs in first, so
it needs the same credentials as `login`.

### Client options

| Option | Meaning |
|---|---|
| `--user` | local profile name on the device (never sent to the server) |
| `--id`, `--pw` | identity `ID_i` and password `PW_i` |
| `--avatar` | avatar name `avt_i` (registration) |
| `--avatar-seed` | avatar design (registration; default derived from the name) |
| `--bio-seed` | simulated face; at login, a different value simulates an impostor |
| `--listen` / `--peer AVT` | `interact`: act as responder / initiate with avatar `AVT` |

### Troubleshooting

- **`python` is not recognized:** use the launcher `py` instead (e.g. `py -m venv venv`).
- **Garbled symbols or `UnicodeEncodeError` in the output:** set UTF-8 output once per
  terminal — PowerShell: `$env:PYTHONIOENCODING="utf-8"`, Command Prompt:
  `set PYTHONIOENCODING=utf-8`.
- **Running the client on a phone:** use the IP the server printed instead of
  `127.0.0.1`, and allow Python through Windows Firewall when prompted.
- **`ERR_ADDRESS_IN_USE` / `WinError 10048`:** another program is holding Windows's
  outgoing ports. Check with `Get-NetTCPConnection -State Bound | Group-Object OwningProcess`;
  on ASUS laptops it is usually *LightingService* (Armoury Crate). Restart that service or the laptop.
- **Start over:** stop the server, run `venv\Scripts\python src\reset_state.py`
  (`--keep-keys` keeps the server keypair), then start the server again.
- **A login occasionally fails with a fuzzy extractor error:** the simulated face
  re-scan was too noisy (~0.7% of attempts), just like a real re-scan. Run it again.

## Running the demo

A browser demo of the whole paper: a **live console** for the scenario server
that animates every protocol message as it happens (the paper's Figs. 2-4), and
a **device page** per user that plays the role of their phone or headset. No VR
hardware needed.

### One laptop

```bash
venv\Scripts\python run_demo.py --fresh
```

| Open | What it is |
|---|---|
| `http://127.0.0.1:5000` | Scenario server console &mdash; project this one |
| `http://127.0.0.1:5101` | Alice's device |
| `http://127.0.0.1:5102` | Bob's device |

### Two laptops on the same Wi-Fi or hotspot

**Laptop A** (server + console):

```bash
venv\Scripts\python run_demo.py --role server --fresh
```

It prints its LAN IP and the exact command for laptop B. **Laptop B** (the users' devices):

```bash
venv\Scripts\python run_demo.py --role devices --server <laptop A's IP> --fresh
```

Open the console on laptop A and the two device pages on laptop B. Allow Python
through Windows Firewall on **both** laptops when asked (tick *Private and
Public*; hotspots usually count as Public) &mdash; laptop A needs it for the
devices to connect, laptop B for the console's replay attack to reach a device.
Phones on the same network can open the device pages with laptop B's IP.

### Presenting

Press **▶ Presenter** on the console. A bar walks through ten steps (arrow keys
move between them) and ticks each one off when it happens:

1. Meet the cast &mdash; both devices online.
2. **Register** both users (Fig. 2). Values are prefilled on the device pages.
   SS_j captures the avatar and anchors `FI_i = h(Img_i ‖ x3)`; only `(HID_i, PK_i)` goes on chain.
3. **What the server keeps** &mdash; `{avt_i, RID_i, D1, FI_i, x3}`, never a password, face or key.
4. **Wrong password** on Alice's device &mdash; refused on the device, nothing is sent.
5. **Log in** both users (Fig. 3). `MSG1` carries no identifier.
6. **Authenticate**: on Alice's device press *Authenticate* under Bob (Fig. 4). Both
   derive the same `SK_ij`; the console shows matching key fingerprints.
7. **Attacks** from the console's attacker toolkit: forged login, stale timestamp,
   clone registration, forged notification, replayed login &mdash; all blocked.
8. **Deepfake** Bob, then authenticate with him again: the forgery looks identical but
   its appearance bytes differ, so `FI' ≠ FI` and Alice rejects him. Bob's device then
   restores his genuine avatar.
9. **Perfect-copy takeover**: *Take over with a perfect copy* on Bob, then verify him
   again. His look is byte-for-byte identical and the attacker answers every message
   meant for him &mdash; but without Bob's secrets it can only guess the final proof, so
   Alice rejects it. (The deepfake menu's *pixel-perfect (look only)* option passes on
   purpose: only the look is copied and the real Bob still answers.)
10. Wrap-up.

Playback speed (½× / 1× / 3×) is in the console's flow panel; **Clear** empties it.

**Why the device is a separate process.** The scheme's central claim is that
SS_j never learns `ID_i`, `PW_i`, `BIO_i`, `r_i` or `sk_i`. So each device agent
runs on its own, with its own data directory, and calls the same
`mobile_client_sim` functions the CLI uses &mdash; no cryptography is
reimplemented for the web. Devices report only what the server cannot see for
itself (a login refused locally, and the authentication outcome with a
*fingerprint* of `SK_ij`, never the key), so the console can show it.

### Checking the demo still works

```bash
venv\Scripts\python tools\demo_check.py
```

Runs all of the above headlessly and exits non-zero on the first failure.

## Coding standard

Written down in [`pyproject.toml`](pyproject.toml) and checked by ruff:

- **PEP 8** style, code formatted Black-style (`ruff format`), line length 110
- **Imports** sorted: standard library, third-party, then our modules
- **Docstrings** (PEP 257, Google style): every module and class has one; functions where useful
- **Naming**: `snake_case` functions and variables, `CapWords` classes, `UPPER_CASE` constants,
  `_leading_underscore` for module-private helpers
- **Deliberate exception**: protocol values keep the paper's notation (`HID_i`, `RID_i`, `D1`,
  `MS2`, `SK_Ui_SSj`, ...) so the code reads side by side with the paper
- **Files**: LF line endings (`.gitattributes`), pinned dependency versions (`requirements.txt`)
- **Shared data files** are read and written only through `src/storage.py`, under one lock

```bash
venv\Scripts\python -m ruff check .
```
```bash
venv\Scripts\python -m ruff format .
```

## Tests

```bash
venv\Scripts\python -m pytest
```

The suite runs a real server in-process against a temporary data directory
(`METAVERSE_AUTH_DATA_DIR`). Besides the happy paths it checks the Section V claims:
replayed, tampered and stale login messages; wrong password or biometric; clone (Sybil)
registration; unlinkability of login messages; a deepfake avatar in the scene; an
attacker who controls the channel and a perfect visual clone of the peer; forged
notifications; and MS5 replay.

## Performance evaluation

Run these in order; each step reads the previous step's results.

| Step | Command | Produces |
|---|---|---|
| 1 | `venv\Scripts\python bench\primitives.py --label laptop` | Table IV |
| 2 | `venv\Scripts\python bench\protocol.py --label laptop` | Table V (measured), message/storage samples |
| 3 | `venv\Scripts\python bench\comm_cost.py` | Tables VI and IX |
| 4 | `venv\Scripts\python bench\energy.py --label laptop` | Tables VII and VIII |
| 5 | `venv\Scripts\python bench\plots.py --label laptop` | Figs. 5 and 6 |
| — | `venv\Scripts\python eval\biometric_roc.py` | fuzzy-extractor calibration (independent) |

Output goes to `bench/results/` (git-ignored). Pass a `--label` per machine if you run
the two sides on different laptops.

Reference results on a laptop:

| | This implementation | Paper |
|---|---|---|
| Login computation, paper's op model (user Tf+8Th / server 6Th) | 0.34 / 0.011 ms | 21.05 / 0.022 ms |
| Login communication, Table VI (Ui / SSj / total) | 608 / 704 / **1312** bits | 608 / 704 / **1312** bits |
| Login communication (actual binary fields) | 1264 bits | — |
| Memory, Table IX (user / server / chain) | 1344 / 1088 / **576** bits | 1344 / 1088 / **576** bits |
| Energy, Table VIII (E1 / E2 / E3) | 2.3 / 1.2 / 3.4 mJ | 22.7 / 11.9 / 33.7 mJ |
| Avatar authentication computation per side | ~1.3 ms | not reported |

Tables VI and IX reproduce the paper's own rows exactly under its size model. Table VIII
is not an independent measurement: the paper derives energy as `W = U · I · t` from the
three device profiles in Table VII and the user-side time in Table V, so our figures are
lower for the same reason our times are (see below). `bench/energy.py` recomputes the
paper's printed Table VIII from its own inputs first, as a check on that reading, and
agrees to within 0.0005 mJ on every cell.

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
| Size of `sigma_i` in the memory model | not stated | 160 bits, as a string | Only this reading reproduces the paper's 1344-bit user total in Table IX; helper data is not a hash output |

## Known limitations

- Public keys travel and are stored as PEM text (the ledger entry is 1680 bits instead of
  576 under the paper's model); compressed points would close the gap.
- In Phase IV-D the responder gets no key confirmation from the initiator, so it cannot
  tell whether the initiator accepted (as specified in the paper).
- Table VII's voltage and current are the paper's measured device profiles, reused as-is.
  Measuring your own would need the Ampere app on the devices in question; Table VIII
  itself needs no instrument, being arithmetic over Table VII and Table V.
- The fuzzy extractor's 32-byte template carries roughly 64 bits of min-entropy rather
  than the nominal 256, because the noise it must tolerate limits how finely the
  embedding can be quantized. Since the helper string is public by design, that figure
  bounds the secrecy of `r_i`, and it is the `lb` term in the paper's ROR bound. The
  number describes the simulated embeddings, not real faces.
- The server keeps the scene and mailboxes in memory; restart clears them.
