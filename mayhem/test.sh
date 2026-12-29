#!/usr/bin/env bash
# RUNS upstream's gtest suite that mayhem/build.sh compiled (normal flags); reports ctest counts as CTRF.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# Upstream's gtest suite (test/CMakeLists.txt), built by mayhem/build.sh into build-tests/. Every ctest test
# is a gtest case with asserted values; the expected floor stops a missing/empty suite from passing.
MIN_TESTS=700
BUILD="$SRC/build-tests"
[ -f "$BUILD/CTestTestfile.cmake" ] || { echo "missing $BUILD (mayhem/build.sh builds it)" >&2; emit_ctrf cmake-ctest 0 1; exit 1; }
# -V keeps each gtest binary's own output: a case counts as passed only if gtest printed its "[       OK ]" line,
# so a binary that exits 0 without running the assertions (ctest alone would call that Passed) cannot pass.
# The file_map tests (test_file_map and its -DPARLAY_USE_FALLBACK_FILE_MAP twin) write the same temp file names,
# so they race when ctest runs them in parallel: run those serially, everything else in parallel.
out1="$(cd "$BUILD" && ctest -V -j "${MAYHEM_JOBS:-$(nproc)}" --timeout 900 -E FileMap 2>&1)"; rc=$?
out2="$(cd "$BUILD" && ctest -V --timeout 900 -R FileMap 2>&1)"; rc2=$?
[ "$rc2" -ne 0 ] && rc=$rc2
out="$out1"$'\n'"$out2"
printf '%s\n' "$out" | grep -E 'tests passed|tests failed|Total Test time|\*\*\*Failed|\[  FAILED  \]' | tail -n 60
passed=$(printf '%s\n' "$out" | grep -cE '^[0-9]+: \[       OK \]' || true)
skipped=$(printf '%s\n' "$out" | grep -cE '^[0-9]+: \[  SKIPPED \] .* \(' || true)
failed=$(printf '%s\n' "$out" | grep -cE '^[0-9]+: \[  FAILED  \] .* \(' || true)
[ "$rc" -ne 0 ] && [ "$failed" -eq 0 ] && failed=1
total=$(( passed + failed + skipped ))
[ "$total" -lt "$MIN_TESTS" ] && failed=$(( failed + MIN_TESTS - total ))
emit_ctrf cmake-ctest "$passed" "$failed" "$skipped"
