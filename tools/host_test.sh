# Host test build for proxyinsp_core.
#
#   sh tools/host_test.sh            # finds cc / gcc / clang on PATH
#   CC=/path/to/gcc sh tools/host_test.sh
#
# Objects go to $TMPDIR so the repository stays clean.
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
CORE="$ROOT/firmware/components/proxyinsp_core"
OUT="${TMPDIR:-/tmp}/proxyinsp_host_test"
mkdir -p "$OUT"

if [ -z "${CC:-}" ]; then
  for cand in cc gcc clang; do
    if command -v "$cand" >/dev/null 2>&1; then CC="$cand"; break; fi
  done
fi
# Fallback: the portable w64devkit toolchain this project was developed with.
if [ -z "${CC:-}" ] && [ -x "${TMPDIR:-/tmp}/cc/w64devkit/bin/gcc.exe" ]; then
  CC="${TMPDIR:-/tmp}/cc/w64devkit/bin/gcc.exe"
fi
if [ -z "${CC:-}" ]; then
  echo "error: no C compiler found (set CC=/path/to/gcc)" >&2
  exit 2
fi

CFLAGS="-std=c11 -O1 -g -Wall -Wextra -Werror -Wno-unused-parameter -I$CORE/include"
CORPUS="$ROOT/tests/corpus"
BINS=""
status=0

for test in "$CORE"/test/test_*.c; do
  name=$(basename "$test" .c)
  if ! $CC $CFLAGS -o "$OUT/$name" "$test" "$CORE"/src/*.c; then
    echo "build failed: $name" >&2
    status=1
    continue
  fi
  BINS="$BINS $OUT/$name"
done

# Every suite gets the corpus directory; the ones that do not use it ignore the
# argument (test_corpus.c reads it, others take no argv).
for bin in $BINS; do
  "$bin" "$CORPUS" || status=1
done

exit $status
