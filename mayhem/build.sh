#!/usr/bin/env bash
# Builds the parlaylib fuzz harnesses (+ -standalone reproducers) and upstream's gtest suite.
# parlaylib is header-only: nothing to compile for the project itself, the sanitized headers are
# instantiated inside each harness (compiled with $SANITIZER_FLAGS $DEBUG_FLAGS).
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS
cd "$SRC"

CXXFLAGS="-std=c++17 -O1 -I$SRC/include -I$SRC/mayhem -I$SRC/examples"
TARGETS="fuzz_sort fuzz_integer_sort fuzz_group_by fuzz_sequence fuzz_primitives fuzz_hash_table fuzz_tokens fuzz_file_io fuzz_strings"
OBJ="$SRC/build-fuzz"
mkdir -p "$OBJ"

$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$OBJ/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OBJ/standalone_main.o"

build_one() {
  t="$1"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $CXXFLAGS "$SRC/mayhem/$t.cpp" "$OBJ/lsan_off.o" $LIB_FUZZING_ENGINE -pthread -o "/mayhem/$t"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $CXXFLAGS "$SRC/mayhem/$t.cpp" "$OBJ/lsan_off.o" "$OBJ/standalone_main.o" -pthread -o "/mayhem/$t-standalone"
}
for t in $TARGETS; do build_one "$t" & while [ "$(jobs -rp | wc -l)" -ge "$MAYHEM_JOBS" ]; do wait -n; done; done
wait

# Test suite: upstream's own gtest suite (test/CMakeLists.txt), normal flags, offline against the pinned
# googletest in /opt/toolchains/deps (Dockerfile). Out of tree in build-tests/ (gitignored by upstream's build*).
GTEST_SRC="$(ls -d /opt/toolchains/deps/googletest-*/src | head -n1)"
cmake -S "$SRC" -B "$SRC/build-tests" -G Ninja -DCMAKE_BUILD_TYPE=Debug -DPARLAY_TEST=On \
  -DFETCHCONTENT_SOURCE_DIR_GOOGLETEST="$GTEST_SRC" -DFETCHCONTENT_FULLY_DISCONNECTED=ON \
  ${COVERAGE_FLAGS:+-DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS"} -DCMAKE_CXX_FLAGS_DEBUG="-g -gdwarf-3"
cmake --build "$SRC/build-tests" -j "$MAYHEM_JOBS"
