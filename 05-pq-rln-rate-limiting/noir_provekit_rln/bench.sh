#!/usr/bin/env bash
set -euo pipefail

# End-to-end verification, slashing recovery, and benchmark harness for Noir + ProveKit PQ-RLN.
# Usage:
#   PROVEKIT_CLI=/path/to/provekit-cli NARGO=/path/to/nargo ./bench.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROVEKIT_CLI="${PROVEKIT_CLI:-/tmp/pq-bench-s3/target-provekit/release-fast/provekit-cli}"
NARGO="${NARGO:-/tmp/pq-bench-s3/nargo/nargo}"
WORK_DIR="${WORK_DIR:-/tmp/pq-bench-s3/provekit-rln-bench}"
RUNS="${RUNS:-5}"

mkdir -p "$WORK_DIR"
cd "$SCRIPT_DIR"

echo "=== 1. Noir Unit Tests (nargo test) ==="
nice -n 19 "$NARGO" test

echo ""
echo "=== 2. Prepare Prover/Verifier Keys (zk+skyscraper, standard+skyscraper, zk+sha256) ==="
RAYON_NUM_THREADS=2 nice -n 19 "$PROVEKIT_CLI" prepare . \
  --target-dir "$WORK_DIR/target" \
  --pkp "$WORK_DIR/rln_zk_sky.pkp" \
  --pkv "$WORK_DIR/rln_zk_sky.pkv" \
  --witness-mode zk --hash skyscraper > "$WORK_DIR/prep_zk_sky.log" 2>&1

RAYON_NUM_THREADS=2 nice -n 19 "$PROVEKIT_CLI" prepare . \
  --target-dir "$WORK_DIR/target" \
  --pkp "$WORK_DIR/rln_std_sky.pkp" \
  --pkv "$WORK_DIR/rln_std_sky.pkv" \
  --witness-mode standard --hash skyscraper > "$WORK_DIR/prep_std_sky.log" 2>&1

RAYON_NUM_THREADS=2 nice -n 19 "$PROVEKIT_CLI" prepare . \
  --target-dir "$WORK_DIR/target" \
  --pkp "$WORK_DIR/rln_zk_sha.pkp" \
  --pkv "$WORK_DIR/rln_zk_sha.pkv" \
  --witness-mode zk --hash sha256 > "$WORK_DIR/prep_zk_sha.log" 2>&1

echo ""
echo "=== 3. ACIR & R1CS Circuit Stats ==="
RAYON_NUM_THREADS=2 nice -n 19 "$PROVEKIT_CLI" circuit-stats "$WORK_DIR/target/pq_rln_noir.json"

echo ""
echo "=== 4. End-to-End Slashing Verification (Two Real ProveKit Proofs over BN254 Fr) ==="
RAYON_NUM_THREADS=1 nice -n 19 "$PROVEKIT_CLI" prove \
  -p "$WORK_DIR/rln_zk_sky.pkp" -i Prover.toml -o "$WORK_DIR/proof1.np" > /dev/null 2>&1
RAYON_NUM_THREADS=1 nice -n 19 "$PROVEKIT_CLI" verify \
  -v "$WORK_DIR/rln_zk_sky.pkv" --proof "$WORK_DIR/proof1.np" > /dev/null 2>&1

RAYON_NUM_THREADS=1 nice -n 19 "$PROVEKIT_CLI" prove \
  -p "$WORK_DIR/rln_zk_sky.pkp" -i Prover2.toml -o "$WORK_DIR/proof2.np" > /dev/null 2>&1
RAYON_NUM_THREADS=1 nice -n 19 "$PROVEKIT_CLI" verify \
  -v "$WORK_DIR/rln_zk_sky.pkv" --proof "$WORK_DIR/proof2.np" > /dev/null 2>&1
echo "[PASS] Both colliding depth-20 RLN proofs (x1 != x2) generated and verified."

IN1_OUT=$(RAYON_NUM_THREADS=1 nice -n 19 "$PROVEKIT_CLI" show-inputs --hex "$WORK_DIR/rln_zk_sky.pkv" "$WORK_DIR/proof1.np")
IN2_OUT=$(RAYON_NUM_THREADS=1 nice -n 19 "$PROVEKIT_CLI" show-inputs --hex "$WORK_DIR/rln_zk_sky.pkv" "$WORK_DIR/proof2.np")
echo "--- Public inputs bound in proof1.np ---"
echo "$IN1_OUT"
echo "--- Public inputs bound in proof2.np ---"
echo "$IN2_OUT"

python3 - "$IN1_OUT" "$IN2_OUT" <<'PY'
import re, sys

FR_MOD = 21888242871839275222246405745257275088548364400416034343698204186575808495617
EXPECTED_S = 0x1a2b3c4d5e6f708192a3b4c5d6e7f809102132435465768798a9bacbdcedfe

def parse_inputs(text):
    clean = re.sub(r"\x1b\[[0-9;]*m", "", text)
    out = {}
    for line in clean.splitlines():
        m = re.search(r"\b(root|external_nullifier|nullifier|x|y)\b\s*[:=]\s*0x([0-9a-fA-F]+)", line)
        if m:
            out[m.group(1)] = int(m.group(2), 16)
    return out

p1 = parse_inputs(sys.argv[1])
p2 = parse_inputs(sys.argv[2])
for k in ("root", "external_nullifier", "nullifier", "x", "y"):
    assert k in p1 and k in p2, f"Missing public input {k}: p1={p1} p2={p2}"

assert p1["root"] == p2["root"], "Roots must match"
assert p1["external_nullifier"] == p2["external_nullifier"], "External nullifiers must match"
assert p1["nullifier"] == p2["nullifier"], "Internal nullifiers must collide"
assert p1["x"] != p2["x"], "Signals x1 != x2 required for slashing"

dx = (p2["x"] - p1["x"]) % FR_MOD
dy = (p2["y"] - p1["y"]) % FR_MOD
slope = (dy * pow(dx, -1, FR_MOD)) % FR_MOD
s_recovered = (p1["y"] - p1["x"] * slope) % FR_MOD
assert s_recovered == EXPECTED_S, f"Slashing failed: got {hex(s_recovered)}, expected {hex(EXPECTED_S)}"
print(f"[PASS] End-to-end BN254 Fr Shamir slashing recovered exact s = {hex(s_recovered)}")
PY

echo ""
echo "=== 5. Negative Tests (Prover & Verifier Rejection) ==="

# Negative 1: wrong root
sed 's/^root = .*/root = "0x0000000000000000000000000000000000000000000000000000000000000001"/' Prover.toml > "$WORK_DIR/bad_root.toml"
if RAYON_NUM_THREADS=1 nice -n 19 "$PROVEKIT_CLI" prove -p "$WORK_DIR/rln_zk_sky.pkp" -i "$WORK_DIR/bad_root.toml" -o "$WORK_DIR/bad_root.np" > /dev/null 2>&1; then
  echo "[FAIL] Prover accepted wrong root!" >&2; exit 1
else
  echo "[PASS] Prover rejected wrong Merkle root."
fi

# Negative 2: quota violation (message_id == user_message_limit)
sed 's/^message_id = .*/message_id = 3/' Prover.toml > "$WORK_DIR/bad_quota.toml"
if RAYON_NUM_THREADS=1 nice -n 19 "$PROVEKIT_CLI" prove -p "$WORK_DIR/rln_zk_sky.pkp" -i "$WORK_DIR/bad_quota.toml" -o "$WORK_DIR/bad_quota.np" > /dev/null 2>&1; then
  echo "[FAIL] Prover accepted message_id >= user_message_limit!" >&2; exit 1
else
  echo "[PASS] Prover rejected message_id >= user_message_limit."
fi

# Negative 3: forbidden x == 0
sed -e 's/^x = .*/x = "0x0"/' -e 's/^y = .*/y = "0x1a2b3c4d5e6f708192a3b4c5d6e7f809102132435465768798a9bacbdcedfe"/' Prover.toml > "$WORK_DIR/bad_x_zero.toml"
if RAYON_NUM_THREADS=1 nice -n 19 "$PROVEKIT_CLI" prove -p "$WORK_DIR/rln_zk_sky.pkp" -i "$WORK_DIR/bad_x_zero.toml" -o "$WORK_DIR/bad_x_zero.np" > /dev/null 2>&1; then
  echo "[FAIL] Prover accepted x == 0!" >&2; exit 1
else
  echo "[PASS] Prover rejected x == 0."
fi

# Negative 4: tampered y at prove time
sed 's/^y = .*/y = "0x2b350e0aa66e03621b942bf3dd200ea9907188f60f5db1b486146e0366b10ba5"/' Prover.toml > "$WORK_DIR/bad_y.toml"
if RAYON_NUM_THREADS=1 nice -n 19 "$PROVEKIT_CLI" prove -p "$WORK_DIR/rln_zk_sky.pkp" -i "$WORK_DIR/bad_y.toml" -o "$WORK_DIR/bad_y.np" > /dev/null 2>&1; then
  echo "[FAIL] Prover accepted tampered y!" >&2; exit 1
else
  echo "[PASS] Prover rejected tampered y share."
fi

# Negative 5: tampered proof bytes at 4 offsets
python3 - "$WORK_DIR/proof1.np" "$WORK_DIR" <<'PY'
import sys, pathlib
proof_path = pathlib.Path(sys.argv[1])
work_dir = pathlib.Path(sys.argv[2])
data = bytearray(proof_path.read_bytes())
n = len(data)
for label, idx in [("byte0", 0), ("byte32", 32), ("mid", n // 2), ("end", n - 1)]:
    b = bytearray(data)
    b[idx] ^= 0x01
    (work_dir / f"tampered_{label}.np").write_bytes(b)
PY

for label in byte0 byte32 mid end; do
  if RAYON_NUM_THREADS=1 nice -n 19 "$PROVEKIT_CLI" verify -v "$WORK_DIR/rln_zk_sky.pkv" --proof "$WORK_DIR/tampered_${label}.np" > /dev/null 2>&1; then
    echo "[FAIL] Verifier accepted tampered proof ($label)!" >&2; exit 1
  else
    echo "[PASS] Verifier rejected tampered proof ($label)."
  fi
done

# Negative 6: cross-mode VK mismatch
if RAYON_NUM_THREADS=1 nice -n 19 "$PROVEKIT_CLI" verify -v "$WORK_DIR/rln_std_sky.pkv" --proof "$WORK_DIR/proof1.np" > /dev/null 2>&1; then
  echo "[FAIL] Verifier accepted zk proof under standard VK!" >&2; exit 1
else
  echo "[PASS] Verifier rejected cross-mode VK mismatch."
fi

# Negative 7: tamper public y inside decompressed postcard payload & recompress .np
python3 - "$WORK_DIR/proof1.np" "$WORK_DIR/tampered_y_pub.np" <<'PY'
import sys, subprocess, pathlib
raw = pathlib.Path(sys.argv[1]).read_bytes()
zmagic = b"\x28\xb5\x2f\xfd"
pos = raw.index(zmagic)
header = raw[:pos]
p = subprocess.run(["zstd", "-dc"], input=raw[pos:], stdout=subprocess.PIPE, check=True)
dec = bytearray(p.stdout)
# y1 = 0x2b350e0aa66e03621b942bf3dd200ea9907188f60f5db1b486146e0366b10ba4 in little-endian BN254 Fr
y1_le = bytes.fromhex("2b350e0aa66e03621b942bf3dd200ea9907188f60f5db1b486146e0366b10ba4")[::-1]
idx = dec.index(y1_le)
dec[idx] ^= 0x01
p2 = subprocess.run(["zstd", "-c"], input=bytes(dec), stdout=subprocess.PIPE, check=True)
pathlib.Path(sys.argv[2]).write_bytes(header + p2.stdout)
PY

if RAYON_NUM_THREADS=1 nice -n 19 "$PROVEKIT_CLI" verify -v "$WORK_DIR/rln_zk_sky.pkv" --proof "$WORK_DIR/tampered_y_pub.np" > /dev/null 2>&1; then
  echo "[FAIL] Verifier accepted proof with tampered public y!" >&2; exit 1
else
  echo "[PASS] Verifier rejected proof with tampered public y inside .np payload."
fi

echo ""
echo "=== 6. Benchmarks (1 warm-up + median of $RUNS runs, nice -n 19, 1T & 4T) ==="
python3 - "$PROVEKIT_CLI" "$WORK_DIR" "$SCRIPT_DIR/Prover.toml" "$RUNS" <<'PY'
import os, re, statistics, subprocess, sys, time, pathlib

cli, work_dir, prover_toml, runs = sys.argv[1], pathlib.Path(sys.argv[2]), sys.argv[3], int(sys.argv[4])

def parse_ms(output, anchor):
    clean = re.sub(r"\x1b\[[0-9;]*m", "", output)
    m = re.findall(rf"─╯\s+{re.escape(anchor)}:\s+([0-9.]+)[\s\u202f]+(μs|us|ms|s)\s+duration", clean)
    if not m:
        return None
    val, unit = float(m[-1][0]), m[-1][1]
    if unit in ("μs", "us"):
        return val / 1000.0
    if unit == "ms":
        return val
    if unit == "s":
        return val * 1000.0
    return val

def uncompressed_np_bytes(path):
    raw = path.read_bytes()
    pos = raw.index(b"\x28\xb5\x2f\xfd")
    p = subprocess.run(["zstd", "-dc"], input=raw[pos:], stdout=subprocess.PIPE, check=True)
    return len(p.stdout)

def measure_cmd(cmd, env):
    t0 = time.perf_counter()
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    out, err = p.communicate()
    t1 = time.perf_counter()
    if p.returncode != 0:
        raise RuntimeError(f"Command failed ({p.returncode}): {cmd}\n{out.decode()}\n{err.decode()}")
    text = out.decode(errors="replace") + "\n" + err.decode(errors="replace")
    return (t1 - t0) * 1000.0, text

def measure_peak_rss_mb(cmd, env):
    code = (
        "import resource, subprocess, sys; "
        "subprocess.run(sys.argv[1:], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True); "
        "print(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)"
    )
    res = subprocess.run([sys.executable, "-c", code, *cmd], env=env, stdout=subprocess.PIPE, check=True)
    return int(res.stdout.decode().strip()) / 1024.0

configs = [
    ("zk + skyscraper", "rln_zk_sky"),
    ("standard + skyscraper", "rln_std_sky"),
    ("zk + sha256", "rln_zk_sha"),
]

print(f"{'Config':<22} | {'T':>2} | {'PKP':>9} | {'PKV':>8} | {'Proof(.np)':>10} | {'Proof(raw)':>10} | {'Prove Core':>10} | {'Prove CLI':>10} | {'Verify Core':>11} | {'Verify CLI':>10} | {'Prove RSS':>9} | {'Verify RSS':>10}")
print("-" * 148)

for label, tag in configs:
    pkp = work_dir / f"{tag}.pkp"
    pkv = work_dir / f"{tag}.pkv"
    proof = work_dir / f"proof_{tag}.np"
    pkp_sz = pkp.stat().st_size
    pkv_sz = pkv.stat().st_size

    for threads in (1, 4):
        env = os.environ.copy()
        env["RAYON_NUM_THREADS"] = str(threads)
        prove_cmd = ["nice", "-n", "19", cli, "prove", "-p", str(pkp), "-i", prover_toml, "-o", str(proof)]
        verify_cmd = ["nice", "-n", "19", cli, "verify", "-v", str(pkv), "--proof", str(proof)]

        measure_cmd(prove_cmd, env)
        measure_cmd(verify_cmd, env)

        p_cli_ms, p_core_ms = [], []
        v_cli_ms, v_core_ms = [], []
        proof_sizes, raw_sizes = [], []
        for _ in range(runs):
            w, txt = measure_cmd(prove_cmd, env)
            p_cli_ms.append(w)
            c = parse_ms(txt, "prove")
            if c is not None:
                p_core_ms.append(c)
            proof_sizes.append(proof.stat().st_size)
            raw_sizes.append(uncompressed_np_bytes(proof))

        for _ in range(runs):
            w, txt = measure_cmd(verify_cmd, env)
            v_cli_ms.append(w)
            c = parse_ms(txt, "verify")
            if c is not None:
                v_core_ms.append(c)

        proof_sz = int(statistics.median(proof_sizes))
        raw_sz = int(statistics.median(raw_sizes))
        p_rss = measure_peak_rss_mb(prove_cmd, env)
        v_rss = measure_peak_rss_mb(verify_cmd, env)

        p_core_str = f"{statistics.median(p_core_ms):>7.2f} ms" if p_core_ms else "       N/A"
        v_core_str = f"{statistics.median(v_core_ms):>8.2f} ms" if v_core_ms else "        N/A"
        print(
            f"{label:<22} | {threads:>2} | {pkp_sz:>8}B | {pkv_sz:>7}B | {proof_sz:>9}B | {raw_sz:>9}B | "
            f"{p_core_str} | {statistics.median(p_cli_ms):>7.2f} ms | "
            f"{v_core_str} | {statistics.median(v_cli_ms):>7.2f} ms | "
            f"{p_rss:>6.2f} MB | {v_rss:>7.2f} MB"
        )
PY
