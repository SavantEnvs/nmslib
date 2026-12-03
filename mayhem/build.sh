#!/usr/bin/env bash
#
# mayhem/build.sh — build nmslib's fuzz harnesses, the legacy sample_dna_substr target and the
# upstream unit-test runner (bunit).
#
# Upstream's CMake hardcodes -march=native/-Ofast and overrides CMAKE_CXX_FLAGS_RELEASE, which
# would drop the sanitizer flags and make the binaries host-specific, so the library sources
# (similarity_search/src/{,space/,method/}*.cc, minus the Eigen-only space_sqfd.cc that upstream
# also leaves out without WITH_EXTRAS) are compiled directly here, twice:
#   build/fuzz — $SANITIZER_FLAGS $DEBUG_FLAGS + SanCov  -> libnmslib.a for the harnesses
#   build/test — upstream's normal release flags          -> libnmslib.a for bunit (test.sh)
# Re-runnable (everything is rebuilt in place) and offline (no fetches).
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

SS="$SRC/similarity_search"
B="$SRC/mayhem/build"
OUT="$SRC/mayhem/out"
H="$SRC/mayhem/harnesses"
mkdir -p "$B" "$OUT"

# x86-64 with SSE4.2 instead of upstream's -march=native (portable across fuzzing hosts).
COMMON="-std=c++11 -pthread -DHAVE_CXX0X -msse4.2 -I$SS/include -I$SS/include/space"

lib_sources() {
  cd "$SS"
  ls src/*.cc src/space/*.cc src/method/*.cc | grep -v '^src/space/space_sqfd.cc$'
}

# build_lib <dir> <flags...>: compile every library source into <dir>/obj and archive libnmslib.a.
build_lib() {
  local dir="$1"; shift
  mkdir -p "$dir/obj"
  rm -f "$dir/libnmslib.a"
  # shellcheck disable=SC2016
  lib_sources | sed 's#\.cc$##' | xargs -P "$MAYHEM_JOBS" -I{} sh -c \
    'o="$0/obj/$(echo "$1" | tr / _).o"; cd "$2" && $CXX $3 -c "$1.cc" -o "$o"' \
    "$dir" {} "$SS" "$*"
  ar rcs "$dir/libnmslib.a" "$dir"/obj/*.o
}

# 1) Sanitized + coverage-instrumented library (the fuzzed code).
# Two UBSan checks are relaxed (only these two), because they halt on valid input before any
# fuzzing can happen:
#  - `alignment`: the *_sparse_fast / *_bin_fast spaces pack floats at unaligned offsets by design
#    (include/space/space_sparse_vector_inter.h, src/distcomp_sparse_scalar_fast.cc) — every valid
#    sparse object trips it.
#  - `null`: the readers take `&vec[0]` of a possibly empty std::vector before a zero-length
#    read/copy (include/space/space_sparse_bin_common.h readBinaryStringId on an empty extern id,
#    the dense readers on an empty line) — "reference binding to null" on the 1-byte input.
#    A real null dereference still faults and is reported by ASan as a SEGV.
# ASan and the rest of UBSan stay on and halting.
SANITIZER_FLAGS="$SANITIZER_FLAGS${SANITIZER_FLAGS:+ -fno-sanitize=alignment,null}"
FUZZ_FLAGS="$COMMON -O1 $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link"
build_lib "$B/fuzz" "$FUZZ_FLAGS"

$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$B/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/standalone_main.o"

# link_harness <name> <source> <defines...>: the libFuzzer binary and its -standalone reproducer.
link_harness() {
  local name="$1" src="$2"; shift 2
  $CXX $FUZZ_FLAGS -I"$H" "$@" -c "$H/$src" -o "$B/$name.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE -pthread \
    "$B/$name.o" "$B/lsan_off.o" "$B/fuzz/libnmslib.a" -lm -o "$OUT/$name"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS -pthread \
    "$B/$name.o" "$B/standalone_main.o" "$B/lsan_off.o" "$B/fuzz/libnmslib.a" -lm \
    -o "$OUT/$name-standalone"
}

link_harness fuzz_hnsw_load_index       fuzz_load_index.cc '-DNMS_METHOD="hnsw"'
link_harness fuzz_sw_graph_load_index   fuzz_load_index.cc '-DNMS_METHOD="sw-graph"'
link_harness fuzz_napp_load_index       fuzz_load_index.cc '-DNMS_METHOD="napp"'
link_harness fuzz_vptree_load_index     fuzz_load_index.cc '-DNMS_METHOD="vptree"'
link_harness fuzz_simple_invindx_load_index fuzz_load_index.cc '-DNMS_METHOD="simple_invindx"' \
  '-DNMS_SPACE="negdotprod_sparse_fast"' -DNMS_SPARSE
link_harness fuzz_read_bin_data     fuzz_read_dataset.cc -DNMS_GROUP_BINDATA
link_harness fuzz_read_sparse_text  fuzz_read_dataset.cc -DNMS_GROUP_SPARSE
link_harness fuzz_read_dense_text   fuzz_read_dataset.cc -DNMS_GROUP_DENSE
link_harness fuzz_read_string_data  fuzz_read_dataset.cc -DNMS_GROUP_STRING
link_harness fuzz_read_sparse_bin   fuzz_read_dataset.cc -DNMS_GROUP_SPARSE_BIN
link_harness fuzz_read_sparse_dense_fusion fuzz_read_dataset.cc -DNMS_GROUP_FUSION
link_harness fuzz_params            fuzz_params.cc

# 2) Legacy target: the sample_dna_substr data-prep CLI (file input), sanitized + SanCov so the
#    raw target records coverage.
$CXX -std=c++11 -O1 $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link \
  "$SRC/data/data_conv/dna/sample_dna_substr.cc" "$B/lsan_off.o" -lboost_program_options \
  -o "$OUT/sample_dna_substr"

# 3) Upstream's unit tests (bunit = test/bunit.cc + test/test*.cc minus test_integr.cc, as in
#    similarity_search/test/CMakeLists.txt), with upstream's normal release flags.
TEST_FLAGS="$COMMON -O2 -DNDEBUG $COVERAGE_FLAGS"
build_lib "$B/test" "$TEST_FLAGS"
mkdir -p "$B/test/unit"
for f in "$SS"/test/bunit.cc "$SS"/test/test*.cc; do
  case "$f" in */test_integr.cc) continue ;; esac
  echo "$f"
done | xargs -P "$MAYHEM_JOBS" -I{} sh -c \
  '$CXX $1 -c "$0" -o "$2/$(basename "$0" .cc).o"' {} "$TEST_FLAGS" "$B/test/unit"
$CXX $TEST_FLAGS "$B"/test/unit/*.o "$B/test/libnmslib.a" -lm -o "$OUT/bunit"

echo "build.sh: built $(ls "$OUT" | wc -l) binaries in $OUT"
