#!/usr/bin/env bash
# Builds the vendored IPIR+SP crates (../vendor/ipir-sp/) from upstream: a fresh `git archive` of the pinned commit's
# five crate folders, less the paths ../vendor/ORIGIN.md lists as left out, with this folder's numbered patches
# applied in order (README.md). Works with bash 3.2 (macOS).
#
#   apply.sh <upstream> <destination>
#
# <upstream> is a clone of https://github.com/valargroup/ipir-sp (a local path) or a git URL. <destination> must not
# exist, or must be an empty folder: the script never patches a tree a second time, so it refuses one that holds
# files. To take the copy again, remove ../vendor/ipir-sp/ first. The script prints each path left out and each patch
# applied, and exits 0 when the tree is written, 1 when a patch does not apply (or is already applied), and 2 on a
# usage or git error.
set -euo pipefail
export LC_ALL=C # the patches apply in the byte order of their names

commit=791b5287a26e4fe021f6f1a8fe70b7ab23849787
crates="inspiring reinspiring ipir-native-client ipir-sp simplepir-kernel"
# The paths of the archive that are not copied (../vendor/ORIGIN.md, "What was copied and what was left out").
left_out="inspiring/bench ipir-sp/bench inspiring/fuzz reinspiring/fuzz inspiring/Makefile inspiring/.cargo inspiring/Cargo.lock"

patches_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

if [ $# -ne 2 ] || [ -z "$1" ] || [ -z "$2" ]; then
  echo "usage: apply.sh <path or URL of an ipir-sp clone> <destination folder>" >&2
  exit 2
fi
upstream=$1
destination=$2
if [ -e "$destination" ] && { [ ! -d "$destination" ] || [ -n "$(ls -A "$destination")" ]; }; then
  echo "apply: $destination already holds files; the patches are applied only to a fresh archive" >&2
  exit 2
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/ipir-sp-apply.XXXXXX")
trap 'rm -rf "$work"' EXIT
work=$(cd "$work" && pwd -P) # resolved, as GIT_CEILING_DIRECTORIES compares it below
tree="$work/tree"
mkdir "$tree"

# The archive of the pinned commit, from a local clone or fetched by its hash.
if [ -d "$upstream" ]; then
  source_repo=$upstream
else
  source_repo="$work/repo"
  git init --quiet "$source_repo"
  if ! git -C "$source_repo" fetch --quiet --depth 1 "$upstream" "$commit"; then
    echo "apply: cannot fetch $commit from $upstream" >&2
    exit 2
  fi
fi
if ! git -C "$source_repo" cat-file -e "$commit^{commit}" 2>/dev/null; then
  echo "apply: $upstream does not hold $commit" >&2
  exit 2
fi
# shellcheck disable=SC2086 # the crate list is split on purpose
git -C "$source_repo" archive "$commit" $crates | tar -x -C "$tree"

for path in $left_out; do
  if [ ! -e "$tree/$path" ]; then
    echo "apply: $path is listed as left out but is not in upstream's $commit" >&2
    exit 1
  fi
  rm -rf "${tree:?}/$path"
  echo "left out: $path"
done

# `git apply` outside any repository works as a strict `patch -p1` (no fuzz). The ceiling keeps it from finding a
# repository above the scratch folder, whose paths it would then use instead.
apply() {
  (cd "$tree" && GIT_CEILING_DIRECTORIES=$work git apply --whitespace=nowarn "$@")
}
found=0
for patch in "$patches_dir"/[0-9][0-9][0-9][0-9]-*.patch; do
  [ -e "$patch" ] || continue
  found=1
  name=$(basename "$patch")
  if ! apply --check "$patch" 2>"$work/error"; then
    if apply --check --reverse "$patch" 2>/dev/null; then
      echo "apply: $name is already applied (by upstream's $commit or an earlier patch); remove it" >&2
    else
      sed 's/^/  /' "$work/error" >&2
      echo "apply: $name does not apply to upstream's $commit" >&2
    fi
    exit 1
  fi
  apply "$patch"
  echo "applied: $name"
done
if [ "$found" = 0 ]; then
  echo "apply: no numbered patch in $patches_dir" >&2
  exit 2
fi

mkdir -p "$destination"
(cd "$tree" && tar -cf - .) | (cd "$destination" && tar -xf -)
echo "apply: $destination is upstream's $commit, less the paths left out, with the patches applied"
