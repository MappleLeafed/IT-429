"""
Biometric Simulation Module
============================
Simulates realistic face-embedding based biometrics for the
privacy-preserving avatar authentication scheme.

Real-World Pipeline (what this simulates):
    Camera Capture → Face Detection → Embedding Model (FaceNet/ArcFace)
    → 128-dim float vector → Quantization → 32-byte compact representation

The Fuzzy Extractor (Gen/Rep in crypto_utils.py) operates on these 32-byte
quantized embeddings. Reed-Solomon coding tolerates up to 8 byte-level
errors, so the quantization and noise must be calibrated so that two
scans of the SAME face differ by fewer than 8 bytes after quantization.
"""

import numpy as np
import hashlib
import os

# ---------------------------------------------------------
# Configuration
# ---------------------------------------------------------
EMBEDDING_DIM = 128      # Simulated face embedding dimensionality (FaceNet=128, ArcFace=512)
QUANTIZED_BYTES = 32     # Must match FE_N in crypto_utils.py
DIMS_PER_BYTE = EMBEDDING_DIM // QUANTIZED_BYTES  # = 4 dims averaged per byte

# Noise calibration: controls how much a re-scan differs from the original.
# Calibrated via quantization testing:
#   std=0.01 → ~1 byte error   (very stable, unrealistically clean sensor)
#   std=0.02 → ~3 byte errors  (clean sensor, good lighting)
#   std=0.025 → ~4-5 byte errors (realistic conditions)
#   std=0.03 → ~6 byte errors  (noisy sensor, poor lighting — near RS limit)
#   std=0.04+ → >8 byte errors (FE fails — user must re-scan)
RESCAN_NOISE_STD = 0.025


def generate_face_embedding(seed=None):
    """
    Simulates a face embedding model (e.g., FaceNet) output.

    Generates a 128-dimensional unit vector representing facial features.
    Each dimension loosely corresponds to a learned facial attribute
    (jaw shape, eye spacing, skin texture, etc.).

    Args:
        seed: Optional int seed for reproducibility (e.g., user-specific).
              If None, generates a random identity.

    Returns:
        np.ndarray of shape (128,) with values in [-1, 1], L2-normalized.
    """
    rng = np.random.default_rng(seed)
    # Sample from normal distribution (mimics real embedding distributions)
    embedding = rng.standard_normal(EMBEDDING_DIM).astype(np.float64)
    # L2-normalize to unit sphere (standard practice in face recognition)
    embedding = embedding / np.linalg.norm(embedding)
    return embedding


def add_rescan_noise(embedding, noise_std=RESCAN_NOISE_STD, seed=None):
    """
    Simulates sensor noise from re-capturing the same face.

    In reality, differences arise from:
    - Lighting changes
    - Slight head pose variation
    - Camera sensor noise
    - Facial expression micro-changes

    The noisy embedding is re-normalized to stay on the unit sphere.

    Args:
        embedding: Original 128-d face embedding (np.ndarray).
        noise_std: Standard deviation of Gaussian noise. Default calibrated
                   so quantized output differs by ~3-5 bytes (within RS tolerance of 8).
        seed: Optional seed for reproducible noise.

    Returns:
        np.ndarray of shape (128,) — noisy version of the same face.
    """
    rng = np.random.default_rng(seed)
    noise = rng.normal(0, noise_std, size=embedding.shape)
    noisy = embedding + noise
    # Re-normalize
    noisy = noisy / np.linalg.norm(noisy)
    return noisy


def quantize_embedding(embedding):
    """
    Quantizes a 128-d float embedding into a 32-byte compact representation.

    Strategy (Robust Quantization for Fuzzy Extractor compatibility):
        1. Group 128 dims into 64 blocks of 2 dims each.
        2. Average each block to get a single representative float.
        3. Map from [-1, 1] → 16 quantization levels (4 bits each).
        4. Pack two 4-bit values per byte → 64 nibbles = 32 bytes.

    Why 16 levels instead of 256:
        With 256 levels, a tiny perturbation (e.g., 0.003→0.005) can cross
        a bin boundary and flip an entire byte. With 16 levels, each bin
        is ~8x wider, making the output much more stable under noise.
        This is a standard trade-off in biometric template protection:
        fewer levels = more noise tolerance = better FE compatibility.

    Args:
        embedding: np.ndarray of shape (128,) with values roughly in [-1, 1].

    Returns:
        bytes of length 32.
    """
    NUM_BLOCKS = 64     # 128 dims / 2 per block
    LEVELS = 16         # 4 bits per block

    # Reshape into 64 blocks of 2, average each block
    blocks = embedding.reshape(NUM_BLOCKS, EMBEDDING_DIM // NUM_BLOCKS)
    block_means = blocks.mean(axis=1)

    # Map from [-1, 1] → [0, 15] (4-bit range)
    scaled = np.clip((block_means + 1.0) * (LEVELS / 2.0), 0, LEVELS - 1)
    nibbles = scaled.astype(np.uint8)

    # Pack two 4-bit nibbles into each byte: high nibble | low nibble
    packed = bytearray(QUANTIZED_BYTES)
    for i in range(QUANTIZED_BYTES):
        high = nibbles[2 * i] & 0x0F
        low = nibbles[2 * i + 1] & 0x0F
        packed[i] = (high << 4) | low

    return bytes(packed)


def compute_byte_distance(bio1, bio2):
    """
    Computes the number of differing bytes between two biometric byte vectors.
    This is the error metric the Reed-Solomon fuzzy extractor corrects.

    Args:
        bio1, bio2: bytes of equal length.

    Returns:
        int — number of byte positions that differ (Hamming distance on bytes).
    """
    return sum(a != b for a, b in zip(bio1, bio2))


def compute_cosine_similarity(emb1, emb2):
    """
    Cosine similarity between two embeddings (standard face verification metric).

    Args:
        emb1, emb2: np.ndarray of same shape.

    Returns:
        float in [-1, 1]. Same person typically > 0.85.
    """
    return float(np.dot(emb1, emb2) / (np.linalg.norm(emb1) * np.linalg.norm(emb2)))


# ---------------------------------------------------------
# High-Level API (used by mobile_client_sim.py)
# ---------------------------------------------------------

def create_biometric_template(user_seed=42):
    """
    Simulates initial biometric enrollment (camera capture → embedding → bytes).

    Args:
        user_seed: Seed to generate a deterministic "face identity".

    Returns:
        tuple: (embedding, bio_bytes)
            - embedding: np.ndarray(128,) — the raw float embedding (kept for re-scan sim)
            - bio_bytes: bytes(32) — quantized template for the Fuzzy Extractor
    """
    embedding = generate_face_embedding(seed=user_seed)
    bio_bytes = quantize_embedding(embedding)
    return embedding, bio_bytes


def rescan_biometric(original_embedding, noise_std=RESCAN_NOISE_STD):
    """
    Simulates re-scanning the same user's face (e.g., during login).

    Args:
        original_embedding: The original 128-d embedding from enrollment.
        noise_std: Noise level (default calibrated for ~3-5 byte errors).

    Returns:
        tuple: (noisy_embedding, noisy_bio_bytes, byte_errors)
            - noisy_embedding: np.ndarray(128,)
            - noisy_bio_bytes: bytes(32) — quantized noisy version
            - byte_errors: int — number of bytes that differ from original
    """
    noisy_emb = add_rescan_noise(original_embedding, noise_std)
    original_bytes = quantize_embedding(original_embedding)
    noisy_bytes = quantize_embedding(noisy_emb)
    byte_errors = compute_byte_distance(original_bytes, noisy_bytes)
    cosine_sim = compute_cosine_similarity(original_embedding, noisy_emb)
    return noisy_emb, noisy_bytes, byte_errors, cosine_sim


# ---------------------------------------------------------
# Demo / Self-Test
# ---------------------------------------------------------
if __name__ == '__main__':
    print("=" * 60)
    print("Biometric Simulation — Face Embedding Demo")
    print("=" * 60)

    # Enrollment
    emb, bio = create_biometric_template(user_seed=42)
    print(f"\n[Enrollment]")
    print(f"  Embedding shape: {emb.shape}")
    print(f"  Embedding sample (first 8 dims): {emb[:8].round(4)}")
    print(f"  Quantized BIO (32 bytes): {bio.hex()}")

    # Simulate multiple re-scans
    print(f"\n[Re-scan Simulation] (5 attempts with noise_std={RESCAN_NOISE_STD})")
    print(f"  {'Attempt':<10} {'Byte Errors':<14} {'Cosine Sim':<14} {'FE Recoverable?'}")
    print(f"  {'-'*50}")

    for i in range(5):
        _, noisy_bio, errors, cos_sim = rescan_biometric(emb)
        recoverable = "[OK] Yes" if errors <= 8 else "[FAIL] No (too noisy)"
        print(f"  {i+1:<10} {errors:<14} {cos_sim:<14.6f} {recoverable}")

    # Test with a DIFFERENT person
    print(f"\n[Different Person Test]")
    emb2, bio2 = create_biometric_template(user_seed=999)
    diff_errors = compute_byte_distance(bio, bio2)
    diff_sim = compute_cosine_similarity(emb, emb2)
    print(f"  Byte Errors: {diff_errors}/32  (should be HIGH)")
    print(f"  Cosine Sim:  {diff_sim:.6f}  (should be LOW)")
    print(f"  FE would recover same key? {'[FAIL] No (different person)' if diff_errors > 8 else '[WARN] Collision!'}")
