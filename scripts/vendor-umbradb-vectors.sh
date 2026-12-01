#!/usr/bin/env bash
# Copies, unchanged, the JSON files of UmbraDB's private-sync test vectors that the iOS library's tests run against
# (`mobile/tests/`) into mobile/tests/vectors/, and records the commit they come from in mobile/tests/vectors/COMMIT.
# Only the folders whose vectors hold keys and the values the scan, the ledger's functions and the tree hashes give.
#
#   scripts/vendor-umbradb-vectors.sh <path to a clone of UmbraDB> <commit>
#
# The files are read from the commit itself (git archive), not from the clone's working files, so what is copied is
# what the commit holds.
set -euo pipefail
REPO="$(cd "$1" && pwd)"
COMMIT="$(git -C "$REPO" rev-parse --verify "$2^{commit}")"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$HERE/mobile/tests/vectors"
VECTORS="test/private-sync/vectors"
FOLDERS=(commitments-file read-record first-coins poseidon output-ciphertext merkle-path shielded-path
  dust-commitment-path dust-generation-path)
TMP="$(mktemp -d "${TMPDIR:-/tmp}/umbradb-vectors.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
git -C "$REPO" archive "$COMMIT" $(printf "$VECTORS/%s " "${FOLDERS[@]}") | tar -x -C "$TMP"
rm -rf "$OUT"
mkdir -p "$OUT"
for folder in "${FOLDERS[@]}"; do
  mkdir -p "$OUT/$folder"
  cp "$TMP/$VECTORS/$folder"/*.json "$OUT/$folder/"
done
printf '%s\n' "$COMMIT" > "$OUT/COMMIT"
echo "vendored $(find "$OUT" -name '*.json' | wc -l | tr -d ' ') files of UmbraDB $COMMIT into $OUT"
