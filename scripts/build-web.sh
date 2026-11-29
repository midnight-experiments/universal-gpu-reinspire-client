#!/usr/bin/env bash
# Builds what the Web takes, into dist/web/:
#
#   ipir-sp-client.wasm   the C-ABI WebAssembly of the IPIR+SP client (wasm/, crate ipir-sp-wasm), compared with
#                         reference/ipir-sp-client.wasm.sha256, the digest of the file UmbraDB commits. Exit 1 if it
#                         differs.
#   pss-kernel.wasm       the scan kernel as committed (scan/kernel/pss-kernel.wasm), after checking it against its
#                         recorded digest. `scan/kernel/build.sh --check` rebuilds it in Docker and compares.
#   scan/web/             the kernel's wrapper and the reader of the encryption secret key (TypeScript, Web APIs only)
#   scan/webgpu/          the scan on WebGPU: the WGSL kernel and its driver (TypeScript), with a known scan to check
#                         a GPU before it is used
#   COMMIT                this repository's commit, with `-dirty` when the tree has changes
#
# The build is reproducible, as UmbraDB's `native/ipir-sp/build.sh wasm` makes it: the committed Cargo.lock
# (`--locked`), the profile `wasm` of Cargo.toml (fat LTO, one codegen unit, `panic = "abort"`, symbols stripped), and
# this folder, the cargo registry's sources and the rustup home remapped out of the binary (`--remap-path-prefix`),
# under the names UmbraDB's build gives them. Cargo runs with an environment of its own (none of the caller's
# RUSTFLAGS, CARGO_PROFILE_*, RUSTC_WRAPPER, ...) and a CARGO_HOME of its own inside the target folder, which shares
# the caller's downloaded index and packages and has no configuration file.
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
cd "$HERE"

# Both spellings of a folder: as given, and with its symbolic links resolved (cargo may report either).
spellings() {
  echo "$1"
  if [[ -d "$1" ]]; then (cd "$1" && pwd -P); fi
}

target="$HERE/target"
caller_home="${CARGO_HOME:-$HOME/.cargo}"
rustup_home="${RUSTUP_HOME:-$HOME/.rustup}"
mkdir -p "$caller_home/registry/index" "$caller_home/registry/cache" "$target"
home="$target/cargo-home"
rm -rf "$home"
mkdir -p "$home/registry/src"
ln -s "$caller_home/registry/index" "$home/registry/index"
ln -s "$caller_home/registry/cache" "$home/registry/cache"
# The later remapping wins where two match: the registry's sources, inside this folder, after the folder.
flags=(--cfg 'getrandom_backend="custom"')
while IFS= read -r path; do flags+=("--remap-path-prefix=$path=/ipir-sp"); done < <(spellings "$HERE")
while IFS= read -r path; do flags+=("--remap-path-prefix=$path=/crates"); done < <(spellings "$home/registry/src")
while IFS= read -r path; do flags+=("--remap-path-prefix=$path=/rustup"); done < <(spellings "$rustup_home")
# The flags go through CARGO_ENCODED_RUSTFLAGS (separated by 0x1f), which no other RUSTFLAGS setting overrides.
encoded="$(printf '%s\037' "${flags[@]}")"
passed=()
for name in http_proxy https_proxy HTTP_PROXY HTTPS_PROXY no_proxy NO_PROXY all_proxy ALL_PROXY SSL_CERT_FILE \
  SSL_CERT_DIR RUSTUP_DIST_SERVER RUSTUP_UPDATE_ROOT TMPDIR; do
  if [[ -n "${!name:-}" ]]; then passed+=("$name=${!name}"); fi
done
env -i PATH="$PATH" HOME="$HOME" RUSTUP_HOME="$rustup_home" CARGO_HOME="$home" CARGO_TARGET_DIR="$target" \
  CARGO_ENCODED_RUSTFLAGS="${encoded%$'\037'}" ${passed[@]+"${passed[@]}"} \
  nice -n 10 cargo build -j "${JOBS:-4}" --locked --profile wasm --target wasm32-unknown-unknown -p ipir-sp-wasm

mkdir -p dist/web
cp "$target/wasm32-unknown-unknown/wasm/ipir_sp_wasm.wasm" dist/web/ipir-sp-client.wasm
chmod 644 dist/web/ipir-sp-client.wasm
built="$(shasum -a 256 dist/web/ipir-sp-client.wasm | cut -d' ' -f1)"
reference="$(cut -d' ' -f1 reference/ipir-sp-client.wasm.sha256)"
echo "$built  ipir-sp-client.wasm" > dist/web/ipir-sp-client.wasm.sha256
echo "dist/web/ipir-sp-client.wasm $(wc -c < dist/web/ipir-sp-client.wasm | tr -d ' ') bytes, sha256 $built"
[[ "$built" == "$reference" ]] || { echo "differs from reference/ipir-sp-client.wasm.sha256 ($reference)" >&2; exit 1; }
echo "equals the reference digest"

kernel="$(shasum -a 256 scan/kernel/pss-kernel.wasm | cut -d' ' -f1)"
[[ "$kernel" == "$(cut -d' ' -f1 scan/kernel/pss-kernel.wasm.sha256)" ]] || {
  echo "scan/kernel/pss-kernel.wasm does not match scan/kernel/pss-kernel.wasm.sha256" >&2
  exit 1
}
cp scan/kernel/pss-kernel.wasm scan/kernel/pss-kernel.wasm.sha256 dist/web/
rm -rf dist/web/scan
mkdir -p dist/web/scan
cp -R scan/web scan/webgpu dist/web/scan/
commit="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
[[ -z "$(git status --porcelain 2>/dev/null)" ]] || commit="$commit-dirty"
echo "$commit" > dist/web/COMMIT
echo "dist/web/pss-kernel.wasm $(wc -c < dist/web/pss-kernel.wasm | tr -d ' ') bytes, sha256 $kernel; scan/web, scan/webgpu; commit $commit"
