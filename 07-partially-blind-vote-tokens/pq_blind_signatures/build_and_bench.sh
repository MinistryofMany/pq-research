#!/usr/bin/env bash
set -euo pipefail

# Reproducible build and benchmark harness for Jeudy-Sanders CRYPTO 2025
# Usage: ./build_and_bench.sh [/path/to/lattice-blind-signature]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UPSTREAM_DIR="${1:-/tmp/pq-bench-s4/lattice-blind-signature}"
WORK_DIR="${2:-/tmp/pq-bench-s4/lbsig-work}"

if [ ! -d "${UPSTREAM_DIR}/code" ]; then
  echo "Cloning upstream lattice-blind-signature into ${UPSTREAM_DIR}..."
  git clone --depth 1 https://github.com/latticeblindsignature/lattice-blind-signature "${UPSTREAM_DIR}"
fi

nix shell nixpkgs#gcc nixpkgs#cmake nixpkgs#gnumake nixpkgs#gmp.dev nixpkgs#mpfr.dev nixpkgs#flint -c bash -c "
set -euo pipefail
FLINT_DIR=\$(nix eval --raw nixpkgs#flint.outPath)
GMP_DEV=\$(nix eval --raw nixpkgs#gmp.dev.outPath)
MPFR_DEV=\$(nix eval --raw nixpkgs#mpfr.dev.outPath)
rm -rf '${WORK_DIR}'
cp -r '${UPSTREAM_DIR}/code' '${WORK_DIR}'
cp '${SCRIPT_DIR}/bench_e2e.c' '${WORK_DIR}/bench/bench_e2e.c'
sed -i \"s|\\\${CMAKE_SOURCE_DIR}/libs/flint/libflint.so|\${FLINT_DIR}/lib/libflint.so|g\" '${WORK_DIR}/CMakeLists.txt'
cat >> '${WORK_DIR}/CMakeLists.txt' <<EOF

include_directories(SYSTEM \"\${FLINT_DIR}/include\" \"\${GMP_DEV}/include\" \"\${MPFR_DEV}/include\")
add_executable(bench_e2e \"\\\${BENCH_DIR}/bench_e2e.c\" \\\${SOURCES_LBSIG})
target_include_directories(bench_e2e PUBLIC \\\${INCLUDE_DIR})
target_compile_definitions(bench_e2e PUBLIC REMOVE_ASSERTS=1)
target_compile_options(bench_e2e PUBLIC \\\${BENCH_OPTS})
target_link_options(bench_e2e PUBLIC \\\${BENCH_OPTS})
target_link_libraries(bench_e2e PUBLIC \"\${FLINT_DIR}/lib/libflint.so\" m)
EOF
mkdir -p '${WORK_DIR}/_build'
cd '${WORK_DIR}/_build'
nice -n 19 cmake ..
nice -n 19 make -j 2 bench_e2e bench test
nice -n 19 ./bench_e2e
nice -n 19 ./bench
nice -n 19 ./test
"
