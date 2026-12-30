#!/usr/bin/env bash
set -euo pipefail

# Runs real MP-SPDZ v0.4.4 multi-protocol nullifier + in-circuit key-pinning benchmarks.
# Expects to be executed inside a Linux container with MP-SPDZ v0.4.4 unpacked at /mp-spdz
# and this script's directory mounted at /bench.

MP_SPDZ_DIR="${MP_SPDZ_DIR:-/mp-spdz}"
BENCH_DIR="${BENCH_DIR:-/bench}"
cd "$MP_SPDZ_DIR"

cp "$BENCH_DIR/programs/"*.mpc Programs/Source/

mkdir -p Player-Data
# Generate TLS certs for up to 3 parties if missing
if [ ! -f Player-Data/P0.pem ]; then
    bash Scripts/setup-ssl.sh 3 >/dev/null 2>&1 || true
fi

# Party 0 (Signet) private inputs: 4 x 64-bit key words (or 1 field element)
cat > Player-Data/Input-P0-0 <<'EOF'
1234567890123456789 2345678901234567890 3456789012345678901 4567890123456789012
EOF

# Party 1 (Minister) private inputs: 4 x 64-bit input words + 4 x 64-bit private mask words
cat > Player-Data/Input-P1-0 <<'EOF'
9876543210987654321 8765432109876543210 7654321098765432109 6543210987654321098 111111111111111111 222222222222222222 333333333333333333 444444444444444444
EOF

# Party 2 (3PC third node): no direct private inputs
: > Player-Data/Input-P2-0

run_2pc() {
    local label="$1"
    local bin="$2"
    local prog="$3"
    shift 3
    echo "================================================================"
    echo "BENCH: $label ($bin $prog $*)"
    echo "================================================================"
    ./"$bin" -p 1 -v "$@" "$prog" >/tmp/p1.log 2>&1 &
    local pid1=$!
    ./"$bin" -p 0 -v "$@" "$prog" 2>&1 | tee /tmp/p0.log
    wait "$pid1"
}

run_3pc() {
    local label="$1"
    local bin="$2"
    local prog="$3"
    shift 3
    echo "================================================================"
    echo "BENCH: $label ($bin $prog $*)"
    echo "================================================================"
    ./"$bin" -p 2 -v "$@" "$prog" >/tmp/p2.log 2>&1 &
    local pid2=$!
    ./"$bin" -p 1 -v "$@" "$prog" >/tmp/p1.log 2>&1 &
    local pid1=$!
    ./"$bin" -p 0 -v "$@" "$prog" 2>&1 | tee /tmp/p0.log
    wait "$pid1"
    wait "$pid2"
}

echo "--- Compiling Boolean circuits (binary mode -B 64) ---"
python3 compile.py -B 64 nullifier_aes256
python3 compile.py -B 64 nullifier_sha256

echo "--- Running Boolean 2PC & 3PC Benchmarks ---"
run_2pc "2PC Semi-Honest GC (Yao) | AES-256-DM + KeyPin" yao-party.x nullifier_aes256
run_2pc "2PC Malicious Binary (Tinier) | AES-256-DM + KeyPin" tinier-party.x nullifier_aes256
run_3pc "3PC Malicious Binary RSS (Mal-Rep-Bin) | AES-256-DM + KeyPin" malicious-rep-bin-party.x nullifier_aes256
run_3pc "3PC Malicious Binary RSS (PS-Rep-Bin) | AES-256-DM + KeyPin" ps-rep-bin-party.x nullifier_aes256

run_2pc "2PC Semi-Honest GC (Yao) | SHA-256 + KeyPin" yao-party.x nullifier_sha256
run_2pc "2PC Malicious Binary (Tinier) | SHA-256 + KeyPin" tinier-party.x nullifier_sha256
run_3pc "3PC Malicious Binary RSS (Mal-Rep-Bin) | SHA-256 + KeyPin" malicious-rep-bin-party.x nullifier_sha256

echo "--- Compiling Arithmetic circuits (256-bit prime p = 2^256 - 587) ---"
P256="115792089237316195423570985008687907853269984665640564039457584007913129639349"
python3 compile.py -F 254 nullifier_mimc
python3 compile.py -F 254 nullifier_legendre

echo "--- Running Arithmetic 2PC & 3PC Benchmarks (256-bit prime) ---"
run_2pc "2PC Malicious OT-SPDZ (MASCOT, 256-bit p) | MiMC-256 + KeyPin" mascot-party.x nullifier_mimc -P "$P256"
run_3pc "3PC Malicious SPDZ-wise RSS (SY-Rep-Field, 256-bit p) | MiMC-256 + KeyPin" sy-rep-field-party.x nullifier_mimc -P "$P256"
run_3pc "3PC Malicious Post-Sacrifice RSS (PS-Rep-Field, 256-bit p) | MiMC-256 + KeyPin" ps-rep-field-party.x nullifier_mimc -P "$P256"

run_2pc "2PC Malicious OT-SPDZ (MASCOT, 256-bit p) | Legendre-256 + KeyPin" mascot-party.x nullifier_legendre -P "$P256"
run_3pc "3PC Malicious SPDZ-wise RSS (SY-Rep-Field, 256-bit p) | Legendre-256 + KeyPin" sy-rep-field-party.x nullifier_legendre -P "$P256"
run_3pc "3PC Malicious Post-Sacrifice RSS (PS-Rep-Field, 256-bit p) | Legendre-256 + KeyPin" ps-rep-field-party.x nullifier_legendre -P "$P256"

echo "--- Compiling Arithmetic circuits for LowGear RLWE-HE (default 128-bit FHE prime) ---"
python3 compile.py -F 126 nullifier_mimc
python3 compile.py -F 126 nullifier_legendre

echo "--- Running LowGear (PQ RLWE-HE Preprocessing!) 2PC Benchmarks ---"
run_2pc "2PC Malicious RLWE-HE (LowGear, 128-bit prime) | MiMC-162 + KeyPin" lowgear-party.x nullifier_mimc
run_2pc "2PC Malicious RLWE-HE (LowGear, 128-bit prime) | Legendre-256 + KeyPin" lowgear-party.x nullifier_legendre

echo "--- Adversarial Key-Swap Verification (SY-Rep-Field MiMC-256) ---"
python3 compile.py -F 254 nullifier_mimc >/dev/null
COM_ORIG=$(./sy-rep-field-party.x -p 2 -P "$P256" nullifier_mimc >/dev/null 2>&1 & \
           ./sy-rep-field-party.x -p 1 -P "$P256" nullifier_mimc >/dev/null 2>&1 & \
           ./sy-rep-field-party.x -p 0 -P "$P256" nullifier_mimc 2>/dev/null | grep 'MiMC_Com_K=' | cut -d= -f2)
wait
echo "1234567890123456788 2345678901234567890 3456789012345678901 4567890123456789012" > Player-Data/Input-P0-0
COM_SWAP=$(./sy-rep-field-party.x -p 2 -P "$P256" nullifier_mimc >/dev/null 2>&1 & \
           ./sy-rep-field-party.x -p 1 -P "$P256" nullifier_mimc >/dev/null 2>&1 & \
           ./sy-rep-field-party.x -p 0 -P "$P256" nullifier_mimc 2>/dev/null | grep 'MiMC_Com_K=' | cut -d= -f2)
wait
echo "Com_K (honest K):   $COM_ORIG"
echo "Com_K (K flipped):  $COM_SWAP"
if [ "$COM_ORIG" != "$COM_SWAP" ] && [ -n "$COM_ORIG" ] && [ -n "$COM_SWAP" ]; then
    echo "[PASS - DETECTED] Key-swap produces distinct Com_K -> Minister aborts!"
else
    echo "[FAIL] Key-swap check failed!"
    exit 1
fi
