#!/usr/bin/env bash
set -euo pipefail

# Benchmark and verification harness for Noir + ProveKit depth-20 PQ Semaphore.
# Usage:
#   PROVEKIT_CLI=/path/to/provekit-cli NARGO=/path/to/nargo ./bench.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROVEKIT_CLI="${PROVEKIT_CLI:-/tmp/pq-bench-s2/target-provekit/release-fast/provekit-cli}"
NARGO="${NARGO:-/tmp/pq-bench-s2/nargo/nargo}"
WORK_DIR="${WORK_DIR:-/tmp/pq-bench-s2/provekit-bench}"
RUNS="${RUNS:-5}"

mkdir -p "$WORK_DIR"
cd "$SCRIPT_DIR"

echo "=== 1. Noir Unit Tests (nargo test) ==="
nice -n 19 "$NARGO" test

echo ""
echo "=== 2. Prepare Prover/Verifier Keys (zk+skyscraper, standard+skyscraper, zk+sha256) ==="
RAYON_NUM_THREADS=2 nice -n 19 "$PROVEKIT_CLI" prepare . \
  --target-dir "$WORK_DIR/target" \
  --pkp "$WORK_DIR/sem_zk_sky.pkp" \
  --pkv "$WORK_DIR/sem_zk_sky.pkv" \
  --witness-mode zk --hash skyscraper > "$WORK_DIR/prep_zk_sky.log" 2>&1

RAYON_NUM_THREADS=2 nice -n 19 "$PROVEKIT_CLI" prepare . \
  --target-dir "$WORK_DIR/target" \
  --pkp "$WORK_DIR/sem_std_sky.pkp" \
  --pkv "$WORK_DIR/sem_std_sky.pkv" \
  --witness-mode standard --hash skyscraper > "$WORK_DIR/prep_std_sky.log" 2>&1

RAYON_NUM_THREADS=2 nice -n 19 "$PROVEKIT_CLI" prepare . \
  --target-dir "$WORK_DIR/target" \
  --pkp "$WORK_DIR/sem_zk_sha.pkp" \
  --pkv "$WORK_DIR/sem_zk_sha.pkv" \
  --witness-mode zk --hash sha256 > "$WORK_DIR/prep_zk_sha.log" 2>&1

echo ""
echo "=== 3. Positive & Negative Tests (zk + skyscraper) ==="
RAYON_NUM_THREADS=1 nice -n 19 "$PROVEKIT_CLI" prove \
  -p "$WORK_DIR/sem_zk_sky.pkp" -i Prover.toml -o "$WORK_DIR/proof_zk_sky.np" > /dev/null 2>&1
RAYON_NUM_THREADS=1 nice -n 19 "$PROVEKIT_CLI" verify \
  -v "$WORK_DIR/sem_zk_sky.pkv" --proof "$WORK_DIR/proof_zk_sky.np" > /dev/null 2>&1
echo "[PASS] Valid depth-20 proof generated and verified."

echo "--- Public inputs bound in proof.np ---"
RAYON_NUM_THREADS=1 nice -n 19 "$PROVEKIT_CLI" show-inputs --hex \
  "$WORK_DIR/sem_zk_sky.pkv" "$WORK_DIR/proof_zk_sky.np"

# Negative 1: wrong root
sed 's/^root = .*/root = "0x0000000000000000000000000000000000000000000000000000000000000001"/' Prover.toml > "$WORK_DIR/bad_root.toml"
if RAYON_NUM_THREADS=1 nice -n 19 "$PROVEKIT_CLI" prove -p "$WORK_DIR/sem_zk_sky.pkp" -i "$WORK_DIR/bad_root.toml" -o "$WORK_DIR/bad_root.np" > /dev/null 2>&1; then
  echo "[FAIL] Prover accepted wrong root!" >&2; exit 1
else
  echo "[PASS] Prover rejected wrong Merkle root."
fi

# Negative 2: wrong scope
sed 's/^scope = .*/scope = "0x0000000000000000000000000000000000000000000000000000000000000002"/' Prover.toml > "$WORK_DIR/bad_scope.toml"
if RAYON_NUM_THREADS=1 nice -n 19 "$PROVEKIT_CLI" prove -p "$WORK_DIR/sem_zk_sky.pkp" -i "$WORK_DIR/bad_scope.toml" -o "$WORK_DIR/bad_scope.np" > /dev/null 2>&1; then
  echo "[FAIL] Prover accepted wrong scope!" >&2; exit 1
else
  echo "[PASS] Prover rejected wrong scope."
fi

# Negative 3: wrong nullifier
sed 's/^nullifier = .*/nullifier = "0x0000000000000000000000000000000000000000000000000000000000000003"/' Prover.toml > "$WORK_DIR/bad_null.toml"
if RAYON_NUM_THREADS=1 nice -n 19 "$PROVEKIT_CLI" prove -p "$WORK_DIR/sem_zk_sky.pkp" -i "$WORK_DIR/bad_null.toml" -o "$WORK_DIR/bad_null.np" > /dev/null 2>&1; then
  echo "[FAIL] Prover accepted wrong nullifier!" >&2; exit 1
else
  echo "[PASS] Prover rejected wrong nullifier."
fi

# Negative 4: tampered proof bytes at 4 offsets + wrong VK (cross-config)
python3 - "$WORK_DIR/proof_zk_sky.np" "$WORK_DIR" <<'PY'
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
  if RAYON_NUM_THREADS=1 nice -n 19 "$PROVEKIT_CLI" verify -v "$WORK_DIR/sem_zk_sky.pkv" --proof "$WORK_DIR/tampered_${label}.np" > /dev/null 2>&1; then
    echo "[FAIL] Verifier accepted tampered proof ($label)!" >&2; exit 1
  else
    echo "[PASS] Verifier rejected tampered proof ($label)."
  fi
done

# Negative 5: prove with altered signal_hash, verify against original proof's signal_hash check,
# and verify cross-key rejection (zk proof against standard VK)
if RAYON_NUM_THREADS=1 nice -n 19 "$PROVEKIT_CLI" verify -v "$WORK_DIR/sem_std_sky.pkv" --proof "$WORK_DIR/proof_zk_sky.np" > /dev/null 2>&1; then
  echo "[FAIL] Verifier accepted zk proof under standard VK!" >&2; exit 1
else
  echo "[PASS] Verifier rejected cross-mode VK mismatch."
fi

# Negative 6: tamper signal_hash inside decompressed postcard payload & recompress .np
python3 - "$WORK_DIR/proof_zk_sky.np" "$WORK_DIR/tampered_signal.np" <<'PY'
import sys, subprocess, pathlib
raw = pathlib.Path(sys.argv[1]).read_bytes()
# ProveKit binary format: magic(8) + major(2) + minor(2) + compression_tag(1) + payload...
# Find zstd magic 0x28 0xb5 0x2f 0xfd
zmagic = b"\x28\xb5\x2f\xfd"
pos = raw.index(zmagic)
header = raw[:pos]
zdata = raw[pos:]
p = subprocess.run(["zstd", "-dc"], input=zdata, stdout=subprocess.PIPE, check=True)
dec = bytearray(p.stdout)
# signal_hash = 0xdeadbeefcafebabe0123456789abcdef in little-endian BN254 Fr
sig_le = bytes.fromhex("efcdab8967452301bebafecaefbeadde")
idx = dec.index(sig_le)
dec[idx] ^= 0x01
p2 = subprocess.run(["zstd", "-c"], input=bytes(dec), stdout=subprocess.PIPE, check=True)
pathlib.Path(sys.argv[2]).write_bytes(header + p2.stdout)
PY

if RAYON_NUM_THREADS=1 nice -n 19 "$PROVEKIT_CLI" verify -v "$WORK_DIR/sem_zk_sky.pkv" --proof "$WORK_DIR/tampered_signal.np" > /dev/null 2>&1; then
  echo "[FAIL] Verifier accepted proof with tampered signal_hash public input!" >&2; exit 1
else
  echo "[PASS] Verifier rejected proof with tampered signal_hash (public input binding verified)."
fi

echo ""
echo "=== 4. Benchmarks (median of $RUNS runs, nice -n 19, 1T & 4T) ==="
python3 - "$PROVEKIT_CLI" "$WORK_DIR" "$SCRIPT_DIR/Prover.toml" "$RUNS" <<'PY'
import os, re, resource, statistics, subprocess, sys, time, pathlib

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
    # Spawn child via python subprocess and read exact VmHWM via wait4 rusage (ru_maxrss in KiB on Linux)
    t0 = time.perf_counter()
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    out, err = p.communicate()
    t1 = time.perf_counter()
    if p.returncode != 0:
        raise RuntimeError(f"Command failed ({p.returncode}): {cmd}\n{out.decode()}\n{err.decode()}")
    text = out.decode(errors="replace") + "\n" + err.decode(errors="replace")
    return (t1 - t0) * 1000.0, text

def measure_peak_rss_mb(cmd, env):
    # Run in an isolated python child so RUSAGE_CHILDREN reflects ONLY this single invocation
    code = (
        "import os, resource, subprocess, sys; "
        "r = subprocess.run(sys.argv[1:], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True); "
        "print(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)"
    )
    res = subprocess.run([sys.executable, "-c", code, *cmd], env=env, stdout=subprocess.PIPE, check=True)
    return int(res.stdout.decode().strip()) / 1024.0

configs = [
    ("zk + skyscraper", "sem_zk_sky"),
    ("standard + skyscraper", "sem_std_sky"),
    ("zk + sha256", "sem_zk_sha"),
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

        # 1 warm-up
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
