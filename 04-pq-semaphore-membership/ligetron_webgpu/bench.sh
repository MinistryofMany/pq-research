#!/usr/bin/env bash
set -euo pipefail

# Verification and benchmark harness for Ligetron v1.7.0 depth-20 SHA-256 PQ Semaphore.
# Usage:
#   LIGERO_BUILD=/path/to/build-ligero WASM_BIN=/path/to/pq_semaphore_ligetron.wasm ./bench.sh

LIGERO_BUILD="${LIGERO_BUILD:-/tmp/pq-bench-s2/build-ligero}"
WASM_BIN="${WASM_BIN:-/tmp/pq-bench-s2/target-ligetron-guest/wasm32-wasip1/release/pq_semaphore_ligetron.wasm}"
WORK_DIR="${WORK_DIR:-/tmp/pq-bench-s2/ligero-bench}"
RUNS="${RUNS:-3}"

mkdir -p "$WORK_DIR"
cd "$WORK_DIR"

VKLIB="$(nix path-info nixpkgs#vulkan-loader)/lib"
export LD_LIBRARY_PATH="$VKLIB:/run/opengl-driver/lib:${LD_LIBRARY_PATH:-}"

python3 - "$LIGERO_BUILD" "$WASM_BIN" "$WORK_DIR" "$RUNS" <<'PY'
import hashlib, json, os, pathlib, re, statistics, subprocess, sys, time

ligero_build = pathlib.Path(sys.argv[1])
wasm_bin = sys.argv[2]
work_dir = pathlib.Path(sys.argv[3])
runs = int(sys.argv[4])

prover = str(ligero_build / "webgpu_prover")
verifier = str(ligero_build / "webgpu_verifier")
shader = str(ligero_build / "shader")

DOMAIN_LEAF = b"MINISTRY_LEAF"
DOMAIN_NODE = b"MINISTRY_NODE"
DOMAIN_NULL = b"MINISTRY_NULL"

sk = bytes.fromhex("112233445566778899aabbccddeeff0101ffeeddccbbaa998877665544332211")
scope = hashlib.sha256(b"FreedInk_poll_42").digest()
signal_hash = hashlib.sha256(b"hello-ministry-anon-post").digest()
siblings = [hashlib.sha256(f"sib-{i}".encode()).digest() for i in range(20)]
indices = bytes([(i % 2) for i in range(20)])

cur = hashlib.sha256(DOMAIN_LEAF + sk).digest()
for i in range(20):
    if indices[i] == 0:
        cur = hashlib.sha256(DOMAIN_NODE + cur + siblings[i]).digest()
    else:
        cur = hashlib.sha256(DOMAIN_NODE + siblings[i] + cur).digest()
root = cur
nullifier = hashlib.sha256(DOMAIN_NULL + sk + scope).digest()

def make_cfg(packing, is_verifier=False, root_override=None, scope_override=None, null_override=None, sig_override=None):
    return {
        "program": wasm_bin,
        "shader-path": shader,
        "packing": packing,
        "private-indices": [1, 2, 3],
        "args": [
            {"hex": ("00" * 32) if is_verifier else sk.hex()},
            {"hex": ("00" * (20 * 32)) if is_verifier else b"".join(siblings).hex()},
            {"hex": ("00" * 20) if is_verifier else indices.hex()},
            {"hex": (root_override or root).hex()},
            {"hex": (scope_override or scope).hex()},
            {"hex": (null_override or nullifier).hex()},
            {"hex": (sig_override or signal_hash).hex()},
        ],
    }

def run_isolated(cmd, env):
    # Measure exact wall-clock time AND isolated Peak RSS (ru_maxrss in KiB)
    code = (
        "import resource, subprocess, sys, time\n"
        "t0 = time.perf_counter()\n"
        "p = subprocess.run(sys.argv[1:], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)\n"
        "t1 = time.perf_counter()\n"
        "rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss\n"
        "hdr = f'__RC__={p.returncode}\\n__MS__={(t1-t0)*1000.0:.3f}\\n__RSS_KB__={rss}\\n'.encode()\n"
        "sys.stdout.buffer.write(hdr + p.stdout)\n"
    )
    res = subprocess.run([sys.executable, "-c", code, *cmd], env=env, stdout=subprocess.PIPE, check=True)
    text = res.stdout.decode(errors="replace")
    lines = text.splitlines()
    rc = int(lines[0].split("=")[1])
    ms = float(lines[1].split("=")[1])
    rss_mb = int(lines[2].split("=")[1]) / 1024.0
    out = "\n".join(lines[3:])
    return rc, ms, rss_mb, out

def parse_dur(pattern, out):
    m = re.search(pattern + r":\s+([0-9.]+)\s*(ms|us|s)\b", out)
    if not m:
        return None
    v, u = float(m.group(1)), m.group(2)
    if u == "ms":
        return v
    if u == "s":
        return v * 1000.0
    return v / 1000.0

def parse_ligero_ms(out):
    s1 = parse_dur(r"stage1", out)
    s2 = parse_dur(r"stage2", out)
    s3 = parse_dur(r"stage3", out)
    vt = parse_dur(r"Verify time", out)
    adapter = re.search(r"Selected adapter:\s+([^\n]+)", out)
    lin = re.search(r"Num Linear constraints:\s+(\d+)", out)
    quad = re.search(r"Num quadratic constraints:\s+(\d+)", out)
    return {
        "core_prove_ms": (s1 + s2 + s3) if (s1 is not None and s2 is not None and s3 is not None) else None,
        "core_verify_ms": vt,
        "adapter": adapter.group(1).strip() if adapter else "unknown",
        "linear": int(lin.group(1)) if lin else None,
        "quadratic": int(quad.group(1)) if quad else None,
    }

gpu_env = os.environ.copy()
gpu_env["LIGERO_REQUIRE_GPU"] = "1"
gpu_env["VK_ICD_FILENAMES"] = "/run/opengl-driver/share/vulkan/icd.d/nvidia_icd.json"

print("=== 1. Positive & Negative Tests (NVIDIA RTX 2080 Ti WebGPU, packing=8192) ===")
rc, ms, rss, out = run_isolated(["nice", "-n", "19", prover, json.dumps(make_cfg(8192, False))], gpu_env)
assert rc == 0, f"Positive prove failed:\n{out}"
info = parse_ligero_ms(out)
proof_path = work_dir / "proof_data.gz"
valid_proof = proof_path.read_bytes()
print(f"[PASS] Valid proof generated ({len(valid_proof)} B, linear={info['linear']}, quad={info['quadratic']}, adapter={info['adapter']}).")

rc, ms, rss, out = run_isolated(["nice", "-n", "19", verifier, json.dumps(make_cfg(8192, True))], gpu_env)
assert rc == 0, f"Positive verify failed:\n{out}"
print("[PASS] Valid proof verified with private inputs zeroed.")

# Negative 1: wrong root in prover
bad32 = bytes([0xFF] * 32)
rc, _, _, _ = run_isolated(["nice", "-n", "19", prover, json.dumps(make_cfg(8192, False, root_override=bad32))], gpu_env)
assert rc != 0, "Prover accepted wrong root!"
print("[PASS] Prover rejected wrong Merkle root.")

# Negative 2: wrong scope in prover
rc, _, _, _ = run_isolated(["nice", "-n", "19", prover, json.dumps(make_cfg(8192, False, scope_override=bad32))], gpu_env)
assert rc != 0, "Prover accepted wrong scope!"
print("[PASS] Prover rejected wrong scope.")

# Negative 3: wrong nullifier in prover
rc, _, _, _ = run_isolated(["nice", "-n", "19", prover, json.dumps(make_cfg(8192, False, null_override=bad32))], gpu_env)
assert rc != 0, "Prover accepted wrong nullifier!"
print("[PASS] Prover rejected wrong nullifier.")

# Restore valid proof for verifier negative tests
proof_path.write_bytes(valid_proof)

# Negative 4: wrong root at verifier
rc, _, _, _ = run_isolated(["nice", "-n", "19", verifier, json.dumps(make_cfg(8192, True, root_override=bad32))], gpu_env)
assert rc != 0, "Verifier accepted wrong root!"
print("[PASS] Verifier rejected wrong root against valid proof.")

# Negative 5: wrong signal_hash at verifier
rc, _, _, _ = run_isolated(["nice", "-n", "19", verifier, json.dumps(make_cfg(8192, True, sig_override=bad32))], gpu_env)
assert rc != 0, "Verifier accepted wrong signal_hash!"
print("[PASS] Verifier rejected mismatched signal_hash (public input binding verified).")

# Negative 6: tampered proof bytes (gzip stream + decompressed protobuf cryptographic payload)
import gzip
n = len(valid_proof)
for label, idx in [("gz_byte0", 0), ("gz_byte64", 64), ("gz_mid", n // 2)]:
    b = bytearray(valid_proof)
    b[idx] ^= 0x01
    proof_path.write_bytes(b)
    rc, _, _, _ = run_isolated(["nice", "-n", "19", verifier, json.dumps(make_cfg(8192, True))], gpu_env)
    assert rc != 0, f"Verifier accepted tampered proof ({label})!"
    print(f"[PASS] Verifier rejected tampered proof ({label}).")

raw_proto = bytearray(gzip.decompress(valid_proof))
m = len(raw_proto)
for label, idx in [("proto_mid", m // 2), ("proto_tail", m - 16)]:
    b = bytearray(raw_proto)
    b[idx] ^= 0x01
    proof_path.write_bytes(gzip.compress(bytes(b)))
    rc, _, _, _ = run_isolated(["nice", "-n", "19", verifier, json.dumps(make_cfg(8192, True))], gpu_env)
    assert rc != 0, f"Verifier accepted tampered proof ({label})!"
    print(f"[PASS] Verifier rejected tampered proof ({label}).")

print("\n=== 2. Hardware WebGPU Benchmarks (NVIDIA RTX 2080 Ti, median of %d runs) ===" % runs)
print(f"{'Backend / Packing':<34} | {'Proof (.gz)':>12} | {'Core Prove':>11} | {'Wall Prove':>11} | {'Core Verify':>11} | {'Wall Verify':>11} | {'Prove RSS':>10} | {'Verify RSS':>10}")
print("-" * 128)

for packing in (4096, 8192, 16384):
    p_core, p_wall, p_rss, v_core, v_wall, v_rss, p_sz = [], [], [], [], [], [], []
    for _ in range(runs):
        rc, ms, rss, out = run_isolated(["nice", "-n", "19", prover, json.dumps(make_cfg(packing, False))], gpu_env)
        assert rc == 0, f"Prove packing={packing} failed:\n{out}"
        m = parse_ligero_ms(out)
        p_core.append(m["core_prove_ms"])
        p_wall.append(ms)
        p_rss.append(rss)
        p_sz.append(proof_path.stat().st_size)

        rc, ms, rss, out = run_isolated(["nice", "-n", "19", verifier, json.dumps(make_cfg(packing, True))], gpu_env)
        assert rc == 0, f"Verify packing={packing} failed:\n{out}"
        m = parse_ligero_ms(out)
        v_core.append(m["core_verify_ms"])
        v_wall.append(ms)
        v_rss.append(rss)

    pc = [x for x in p_core if x is not None]
    vc = [x for x in v_core if x is not None]
    pc_s = f"{statistics.median(pc):>8.1f} ms" if pc else "        N/A"
    vc_s = f"{statistics.median(vc):>8.1f} ms" if vc else "        N/A"
    print(
        f"{f'RTX 2080 Ti (packing={packing})':<34} | {int(statistics.median(p_sz)):>10} B | "
        f"{pc_s} | {statistics.median(p_wall):>8.1f} ms | "
        f"{vc_s} | {statistics.median(v_wall):>8.1f} ms | "
        f"{max(p_rss):>7.1f} MB | {max(v_rss):>7.1f} MB",
        flush=True,
    )

print("\n=== 3. CPU-Only Software WebGPU Benchmarks (Mesa llvmpipe Vulkan, packing=8192, 1T & 4T) ===", flush=True)
for threads in (1, 4):
    cpu_env = os.environ.copy()
    cpu_env.pop("LIGERO_REQUIRE_GPU", None)
    cpu_env["VK_ICD_FILENAMES"] = "/run/opengl-driver/share/vulkan/icd.d/lvp_icd.x86_64.json"
    cpu_env["LP_NUM_THREADS"] = str(threads)
    rc, p_ms, p_r, p_out = run_isolated(["nice", "-n", "19", prover, json.dumps(make_cfg(8192, False))], cpu_env)
    assert rc == 0, f"CPU llvmpipe {threads}T prove failed:\n{p_out}"
    pm = parse_ligero_ms(p_out)
    sz = proof_path.stat().st_size

    rc, v_ms, v_r, v_out = run_isolated(["nice", "-n", "19", verifier, json.dumps(make_cfg(8192, True))], cpu_env)
    assert rc == 0, f"CPU llvmpipe {threads}T verify failed:\n{v_out}"
    vm = parse_ligero_ms(v_out)
    pc_s = f"{pm['core_prove_ms']:>8.1f} ms" if pm["core_prove_ms"] is not None else "        N/A"
    vc_s = f"{vm['core_verify_ms']:>8.1f} ms" if vm["core_verify_ms"] is not None else "        N/A"
    print(
        f"{f'CPU llvmpipe {threads}T (packing=8192)':<34} | {sz:>10} B | "
        f"{pc_s} | {p_ms:>8.1f} ms | "
        f"{vc_s} | {v_ms:>8.1f} ms | "
        f"{p_r:>7.1f} MB | {v_r:>7.1f} MB",
        flush=True,
    )
    print(f"  [adapter: {pm['adapter']}]", flush=True)
PY
