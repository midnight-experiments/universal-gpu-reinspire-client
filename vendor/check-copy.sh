#!/usr/bin/env bash
# Checks the vendored IPIR+SP crates against upstream plus the local patches (vendor/ORIGIN.md). Works with bash 3.2
# (macOS).
#
#   check-copy.sh <upstream>
#
# <upstream> is a clone of https://github.com/valargroup/ipir-sp (a local path) or a git URL. The script has
# ../patches/apply.sh build the tree afresh in a scratch folder (a `git archive` of the pinned commit's five crate
# folders, less the paths ORIGIN.md lists as left out, with ../patches/ applied in order) and compares it with
# vendor/ipir-sp/ file by file: every path, its contents, file type and executable bit. So a change to the copy that
# no patch makes, and a patch file that no longer matches the copy, both fail. It exits 0 when nothing differs, 1 when
# anything does or a patch does not apply, and 2 on a usage or git error.
set -euo pipefail

vendor_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
copy="$vendor_dir/ipir-sp"
apply="$vendor_dir/../patches/apply.sh"

if [ $# -ne 1 ] || [ -z "$1" ]; then
  echo "usage: check-copy.sh <path or URL of an ipir-sp clone>" >&2
  exit 2
fi
upstream=$1

work=$(mktemp -d "${TMPDIR:-/tmp}/ipir-sp-check-copy.XXXXXX")
trap 'rm -rf "$work"' EXIT
fresh="$work/fresh"

# The tree as upstream plus the patches makes it. apply.sh prints the paths left out and the patches applied.
set +e
"$apply" "$upstream" "$fresh"
built=$?
set -e
if [ "$built" != 0 ]; then
  echo "check-copy: cannot build upstream plus the patches (apply.sh exited $built)" >&2
  if [ "$built" = 2 ]; then
    echo "check-copy: vendor/ORIGIN.md (\"When upstream cannot be reached\") compares the copy with crates.io instead" >&2
    exit 2
  fi
  exit 1
fi

status=0
# Contents. No name is skipped: a file that upstream plus the patches does not have fails the check whatever it is
# called, a Finder `.DS_Store` in a working tree included (git ignores it, but a forced `git add` does not).
if ! diff -r "$fresh" "$copy" > "$work/diff"; then
  sed "s|$fresh|upstream+patches|g; s|$copy|copy|g" "$work/diff" >&2
  echo "check-copy: the copy differs from upstream plus the patches" >&2
  status=1
fi

# What `diff -r` does not compare: symbolic links and executable bits.
listing() {
  (cd "$1" && find . \( -type l -o \( -type f -perm -u+x \) \) | LC_ALL=C sort)
}
if ! diff <(listing "$fresh") <(listing "$copy") > "$work/modes"; then
  sed -n 's|^< |upstream+patches only: |p; s|^> |copy only: |p' "$work/modes" >&2
  echo "check-copy: symbolic links or executable bits differ from upstream plus the patches" >&2
  status=1
fi

if [ "$status" = 0 ]; then
  echo "check-copy: vendor/ipir-sp/ is upstream's pinned commit, less the paths left out, plus ../patches/"
fi
exit "$status"
