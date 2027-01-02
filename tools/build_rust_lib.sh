#!/bin/sh
# Build the device archive of the Rust core:
#
#   sh tools/build_rust_lib.sh [--target T] [--out DIR] [--debug]
#
# Produces `libproxyinsp_core.a` and regenerates `proxyinsp/ffi.h`. ESP-IDF links
# the archive into the firmware (firmware/components/proxyinsp_core/CMakeLists.txt).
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
# Default target is the ESP32-S3 (Xtensa LX7). Xtensa targets are Tier 3: the
# esp-rs toolchain (`espup install -t esp32s3`) ships rustc and rust-src but no
# prebuilt `core` for them, so this script passes `-Z build-std=core,alloc` to
# compile core/alloc from rust-src. CI installs that toolchain in the build job.
#
# Options:
#   --target T   Rust target triple (default $PI_RUST_TARGET or
#                xtensa-esp32s3-none-elf)
#   --out DIR    where libproxyinsp_core.a lands (default
#                firmware/components/proxyinsp_core/lib/<target>/)
#   --debug      build unoptimised (default: release)
#
# The archive is committed under firmware/components/proxyinsp_core/lib/<target>/
# so a checkout without the Xtensa toolchain still links. Re-run this script
# (CI does) whenever rust/proxyinsp-core changes; `git status` shows a stale
# archive.
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
RUST_DIR="$ROOT/rust"
CRATE="proxyinsp-core"

TARGET="${PI_RUST_TARGET:-xtensa-esp32s3-none-elf}"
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
  OUT="$ROOT/firmware/components/proxyinsp_core/lib/$TARGET"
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
# has no support for them, so pick `esp` when the caller did not pin a
# toolchain explicitly.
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

# `rustc` sits next to the cargo we resolved above (rustup shims).
RUSTC="${RUSTC:-rustc}"
if ! command -v "$RUSTC" >/dev/null 2>&1; then
  for cand in "$(dirname "$CARGO")/rustc" "$HOME/.cargo/bin/rustc" \
    /usr/local/cargo/bin/rustc "$HOME/.cargo/bin/rustc.exe"; do
    if [ -x "$cand" ]; then RUSTC="$cand"; break; fi
  done
fi

NEED_BUILD_STD=""
case "$TARGET" in
  xtensa-*)
    # Xtensa targets are Tier 3: the esp-rs toolchain ships rustc and rust-src,
    # but no prebuilt `core` for them. Without build-std cargo fails with
    # `can't find crate for core`, so compile core/alloc from rust-src instead.
    libdir=$("$RUSTC" --print target-libdir --target "$TARGET" 2>/dev/null || true)
    has_core=""
    if [ -n "$libdir" ] && [ -d "$libdir" ]; then
      for f in "$libdir"/libcore-*.rlib; do
        if [ -f "$f" ]; then
          has_core=1
          break
        fi
      done
    fi
    if [ -z "$has_core" ]; then
      echo "build_rust_lib: no prebuilt core for $TARGET; building core+alloc from rust-src (-Z build-std)"
      NEED_BUILD_STD=1
      # core/alloc and the archive must share one panic strategy: a no_std
      # staticlib cannot unwind.
      CARGO_PROFILE_RELEASE_PANIC=abort
      CARGO_PROFILE_DEV_PANIC=abort
      export CARGO_PROFILE_RELEASE_PANIC CARGO_PROFILE_DEV_PANIC
    fi
    ;;
esac

RELEASE_FLAG="--release"
[ "$PROFILE" = "debug" ] && RELEASE_FLAG=""

# `--crate-type staticlib` must be cargo's own flag (before `--`), not a rustc
# flag forwarded after `--`. With `-Z build-std` the rustc-level flag makes
# rustc see core/alloc only as `.rmeta` and fail with "crate `core` required
# to be available in rlib format"; the cargo-level flag compiles them as rlib
# and also places the archive at target/<triple>/<profile>/libproxyinsp_core.a
# (the rustc-level flag leaves it only in target/.../build/<crate>/<hash>/out).
# `-C panic=abort` after `--` still applies to the final crate only.
set -- --manifest-path "$RUST_DIR/Cargo.toml" -p "$CRATE" \
  --target "$TARGET" --features device --crate-type staticlib
if [ -n "$RELEASE_FLAG" ]; then
  set -- "$@" --release
fi
if [ -n "$NEED_BUILD_STD" ]; then
  "$CARGO" rustc "$@" -Z build-std=core,alloc -- -C panic=abort
else
  "$CARGO" rustc "$@" -- -C panic=abort
fi

ARCHIVE="$RUST_DIR/target/$TARGET/$PROFILE/libproxyinsp_core.a"
if [ ! -f "$ARCHIVE" ]; then
  echo "build_rust_lib: expected archive not found: $ARCHIVE" >&2
  ls -la "$RUST_DIR/target/$TARGET/$PROFILE" 2>/dev/null >&2 || true
  exit 1
fi

mkdir -p "$OUT"
cp "$ARCHIVE" "$OUT/libproxyinsp_core.a"
echo "wrote $OUT/libproxyinsp_core.a"
