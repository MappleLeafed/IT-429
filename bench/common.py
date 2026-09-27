"""Shared helpers for the performance evaluation scripts (paper Section VI)."""
import json
import os
import sys
import time

BENCH_DIR = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(BENCH_DIR, 'results')
SRC_DIR = os.path.join(BENCH_DIR, '..', 'src')
os.makedirs(RESULTS_DIR, exist_ok=True)
sys.path.insert(0, SRC_DIR)

# ---------------------------------------------------------
# Values reported in the paper, for side-by-side comparison
# ---------------------------------------------------------
# Table IV: primitive timings in ms (user device = Honor V20, server = Dell laptop)
PAPER_PRIMITIVES = {
    "Th":  {"user": 0.0066, "server": 0.0037},
    "Ta":  {"user": 0.089,  "server": 0.083},
    "Tm":  {"user": 15.6,   "server": 12.1},
    "Tbp": {"user": 21.8,   "server": 10.2},
    "Tf":  {"user": 21.0,   "server": 17.0},
    "Tbh": {"user": 0.03,   "server": 0.01},
}

# Table V: login & authentication computation cost in ms (user, server)
PAPER_COMPUTATION = {
    "Patwe and Mane [48]": (67.833, 34.4148),
    "Kim et al. [14]":     (62.493, 56.7148),
    "Ryu et al. [12]":     (62.6018, 60.6015),
    "Li et al. [11]":      (109.233, 93.1015),
    "Son et al. [10]":     (62.4528, 58.6148),
    "Proposed (paper)":    (21.0528, 0.0222),
}

# Table VI: login & authentication communication cost in bits
PAPER_COMMUNICATION = {
    "Patwe and Mane [48]": 1504,
    "Kim et al. [14]":     1600,
    "Ryu et al. [12]":     1440,
    "Li et al. [11]":      2336,
    "Son et al. [10]":     1856,
    "Proposed (paper)":    1312,
}

# Section VI-C size model, in bits
SIZE_MODEL = {"hash": 256, "id": 160, "random": 160, "point": 320, "timestamp": 32}

# Operation counts of the proposed scheme's login phase implied by Table V:
# user 21.0528 = Tf + 8*Th (0.0066), server 0.0222 = 6*Th (0.0037)
PAPER_LOGIN_OPS = {"user": {"Tf": 1, "Th": 8}, "server": {"Th": 6}}


def time_ms(fn, iterations):
    """Mean wall time of fn() in milliseconds over `iterations` runs."""
    fn()  # warm-up
    start = time.perf_counter()
    for _ in range(iterations):
        fn()
    return (time.perf_counter() - start) * 1000 / iterations


def save_json(name, data):
    path = os.path.join(RESULTS_DIR, name)
    with open(path, 'w') as f:
        json.dump(data, f, indent=2)
    return path


def load_json(name):
    with open(os.path.join(RESULTS_DIR, name)) as f:
        return json.load(f)


def machine_info():
    import platform
    return {"platform": platform.platform(), "processor": platform.processor() or platform.machine(),
            "python": platform.python_version()}
