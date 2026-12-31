#!/bin/sh
# Build the device archive of the Rust core:
#
#   sh tools/build_rust_lib.sh [--target T] [--out DIR] [--debug]
#
# Produces `libnodeinsp_core.a` and regenerates `nodeinsp/ffi.h`. ESP-IDF links
# the archive into the firmware (firmware/components/nodeinsp_core/CMakeLists.txt).
#
# Host tests do not come through here: they run `cargo test` against the rlib,
# which is what keeps the crate dependency-free and std-testable. That is also
# why `crate-type` in Cargo.toml is only `rlib` — a `staticlib` there would drag
# the no_std/panic=abort requirements into every host test.
#
# The archive needs three things a plain `cargo build` does not give:
#   * `--crate-type staticlib` (passed to rustc via `cargo rustc`)
#   * `--features device`: the panic handler and the global allocator that
#     forwards to the C runtime's malloc/free (lib.rs `device_rt`)
#   * `-C panic=abort`: a no_std staticlib cannot unwind
#
# Default target is the ESP32-S3 (Xtensa LX7). The target ships with the esp-rs
# toolchain (`espup install`, or `rustup target add xtensa-esp32s3-none-elf`
# on a Rust that supports it); CI installs it in the build job.
#
# Options:
#   --target T   Rust target triple (default $NI_RUST_TARGET or
#                xtensa-esp32s3-none-elf)
#   --out DIR    where libnodeinsp_core.a lands (default
#                firmware/components/nodeinsp_core/lib/<target>/)
#   --debug      build unoptimised (default: release)
#
# The archive is committed under firmware/components/nodeinsp_core/lib/<target>/
# so a checkout without the Xtensa toolchain still links. Re-run this script
# (CI does) whenever rust/nodeinsp-core changes; `git status` shows a stale
# archive.
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
RUST_DIR="$ROOT/rust"
CRATE="nodeinsp-core"

TARGET="${NI_RUST_TARGET:-xtensa-esp32s3-none-elf}"
OUT=""
PROFILE="release"

while [ $# -gt 0 ]; do
  case "$1" in
    --target) TARGET="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --debug) PROFILE="debug"; shift ;;
    -h|--help) sed -n '2,34p' "$0"; exit 0 ;;
    *) echo "build_rust_lib: unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [ -z "$OUT" ]; then
  OUT="$ROOT/firmware/components/nodeinsp_core/lib/$TARGET"
fi

CARGO="${CARGO:-cargo}"
if ! command -v "$CARGO" >/dev/null 2>&1; then
  for cand in "$HOME/.cargo/bin/cargo" /usr/local/cargo/bin/cargo "$HOME/.cargo/bin/cargo.exe"; do
    if [ -x "$cand" ]; then CARGO="$cand"; break; fi
  done
fi
if ! command -v "$CARGO" >/dev/null 2>&1; then
  echo "build_rust_lib: cargo not found (set CARGO=/path/to/cargo)" >&2
  exit 2
fi

# Keep the header in step with the archive: a consumer must never compile
# against a signature the library does not export.
if command -v node >/dev/null 2>&1; then
  node "$ROOT/tools/gen_ffi_header.mjs"
else
  echo "build_rust_lib: node not found; skipping ffi.h regeneration" >&2
fi

cd "$RUST_DIR"

# Xtensa targets only exist in the esp-rs toolchain (`espup install`), which
# rustup installs under <rustup_home>/toolchains/esp. The default stable rustc
# has no `core` for xtensa and fails with `can't find crate for core`, so pick
# `esp` when the caller did not pin a toolchain explicitly.
case "$TARGET" in
  xtensa-*)
    if [ -z "${RUSTUP_TOOLCHAIN:-}" ] \
      && [ -d "${RUSTUP_HOME:-$HOME/.rustup}/toolchains/esp" ]; then
      RUSTUP_TOOLCHAIN=esp
      export RUSTUP_TOOLCHAIN
      echo "build_rust_lib: using rustup toolchain 'esp' for $TARGET"
    fi
    ;;
esac

RELEASE_FLAG="--release"
[ "$PROFILE" = "debug" ] && RELEASE_FLAG=""

# `cargo rustc` forwards everything after `--` to rustc for the final crate
# only, which is exactly where `--crate-type staticlib` belongs.
if [ -n "$RELEASE_FLAG" ]; then
  "$CARGO" rustc --manifest-path "$RUST_DIR/Cargo.toml" -p "$CRATE" \
    --target "$TARGET" --features device --release \
    -- --crate-type staticlib -C panic=abort
else
  "$CARGO" rustc --manifest-path "$RUST_DIR/Cargo.toml" -p "$CRATE" \
    --target "$TARGET" --features device \
    -- --crate-type staticlib -C panic=abort
fi

ARCHIVE="$RUST_DIR/target/$TARGET/$PROFILE/libnodeinsp_core.a"
if [ ! -f "$ARCHIVE" ]; then
  echo "build_rust_lib: expected archive not found: $ARCHIVE" >&2
  ls -la "$RUST_DIR/target/$TARGET/$PROFILE" 2>/dev/null >&2 || true
  exit 1
fi

mkdir -p "$OUT"
cp "$ARCHIVE" "$OUT/libnodeinsp_core.a"
echo "wrote $OUT/libnodeinsp_core.a"
