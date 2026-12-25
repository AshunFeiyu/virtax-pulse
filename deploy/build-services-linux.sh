#!/usr/bin/env bash
# Builds static x86_64-unknown-linux-musl Host/Guest service binaries and
# the bpfel-unknown-none aya eBPF TC_ACT_PIPE tap observer on the Linux 6.17+ worker.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "[1/3] Building static musl binaries (pulse-guest-svc, pulse-host-svc, pulse-agent)..."
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl \
  -p pulse-guest-svc \
  -p pulse-host-svc \
  -p pulse-agent

echo "[2/3] Building non-intrusive TC_ACT_PIPE eBPF observer (crates/pulse-ebpf)..."
if rustup toolchain list | grep -q nightly; then
  (cd crates/pulse-ebpf && cargo +nightly build --release \
    --target bpfel-unknown-none \
    -Z build-std=core)
else
  echo "Note: install nightly + bpf-linker on Linux worker to emit pulse-ebpf ELF:"
  echo "  rustup toolchain install nightly --component rust-src && cargo install bpf-linker"
fi

echo "[3/3] Artifacts ready under target/x86_64-unknown-linux-musl/release/"
ls -lh target/x86_64-unknown-linux-musl/release/pulse-{guest-svc,host-svc,agent}
