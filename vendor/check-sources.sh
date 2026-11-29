#!/usr/bin/env bash
# Checks where the IPIR+SP workspace's packages come from (vendor/ORIGIN.md, "Where the packages come from"). Works
# with bash 3.2 (macOS).
#
#   check-sources.sh [<upstream>]
#
# Exits 1 when cargo could take a package of the workspace (the folder above this one) from anywhere but crates.io:
# - a package of Cargo.lock whose `source` is not the crates.io registry, or a registry package without a checksum;
# - a package of Cargo.lock without a `source` whose name no Cargo.toml of the workspace gives (only the workspace's
#   own crates are built from a path);
# - a `[patch]` or `[replace]` table, or a `patch.` or `replace.` key, in a Cargo.toml of the workspace;
# - a Cargo configuration folder (`.cargo/`) in the workspace, in `native/` or at the repository's root, where cargo
#   reads one when it builds the workspace (one can replace a source).
# With <upstream>, a clone of https://github.com/valargroup/ipir-sp (a local path) or a git URL, it also takes the
# pinned commit's root Cargo.lock (fetched by the commit's hash) and exits 1 when a package of both locks, by name and
# version, has another checksum here. It prints, without failing, the registry packages each lock has and the other
# does not. Exit 0 when nothing fails, 2 on a usage or git error.
set -euo pipefail

commit=791b5287a26e4fe021f6f1a8fe70b7ab23849787
registry="registry+https://github.com/rust-lang/crates.io-index"

vendor_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
workspace=$(cd "$vendor_dir/.." && pwd)
repository=$(cd "$workspace/../.." && pwd)

if [ $# -gt 1 ] || { [ $# -eq 1 ] && [ -z "$1" ]; }; then
  echo "usage: check-sources.sh [<path or URL of an ipir-sp clone>]" >&2
  exit 2
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/ipir-sp-check-sources.XXXXXX")
trap 'rm -rf "$work"' EXIT
status=0

# One line per package of a Cargo.lock: name, version, source and checksum, tab-separated, "-" for a missing field.
packages() {
  awk '
    function emit() { if (name != "") print name "\t" version "\t" source "\t" checksum }
    /^\[\[package\]\]/ { emit(); name = ""; version = "-"; source = "-"; checksum = "-"; next }
    /^\[/ { emit(); name = ""; next }
    name == "" && /^name = "/ { name = $3; gsub(/"/, "", name); next }
    /^version = "/ { version = $3; gsub(/"/, "", version); next }
    /^source = "/ { source = $3; gsub(/"/, "", source); next }
    /^checksum = "/ { checksum = $3; gsub(/"/, "", checksum); next }
    END { emit() }
  ' "$1"
}

# The workspace's manifests (its build output left out).
find "$workspace" -path "$workspace/target" -prune -o -name Cargo.toml -type f -print | LC_ALL=C sort \
  > "$work/manifests"

# The crate names the manifests give, from each `[package]` table.
while IFS= read -r manifest; do
  awk '
    /^[[:space:]]*\[/ { in_package = ($0 ~ /^[[:space:]]*\[package\][[:space:]]*(#.*)?$/); next }
    in_package && /^[[:space:]]*name[[:space:]]*=/ { sub(/^[^=]*=[[:space:]]*"/, ""); sub(/".*$/, ""); print }
  ' "$manifest"
done < "$work/manifests" | LC_ALL=C sort -u > "$work/crates"

packages "$workspace/Cargo.lock" > "$work/lock"

# Every package from a source is from the crates.io registry, with a checksum.
while IFS="$(printf '\t')" read -r name version source checksum; do
  if [ "$source" = "-" ]; then
    if ! grep -qxF "$name" "$work/crates"; then
      echo "check-sources: $name $version has no source in Cargo.lock and is not a crate of the workspace" >&2
      status=1
    fi
  elif [ "$source" != "$registry" ]; then
    echo "check-sources: $name $version comes from $source, not crates.io" >&2
    status=1
  elif [ "$checksum" = "-" ]; then
    echo "check-sources: $name $version has no checksum in Cargo.lock" >&2
    status=1
  fi
done < "$work/lock"

# No manifest replaces a source: no [patch] or [replace] table, and no `patch.` or `replace.` key before the first
# table (TOML's dotted form of the same).
while IFS= read -r manifest; do
  awk '
    /^[[:space:]]*\[/ {
      top = 0
      if ($0 ~ /^[[:space:]]*\[[[:space:]]*"?(patch|replace)"?([[:space:]]*[].]|$)/) print FNR ": " $0
      next
    }
    top && /^[[:space:]]*"?(patch|replace)"?[[:space:]]*[.=]/ { print FNR ": " $0 }
  ' top=1 "$manifest" > "$work/found"
  if [ -s "$work/found" ]; then
    sed "s|^|check-sources: ${manifest#"$repository"/}:|" "$work/found" >&2
    echo "check-sources: ${manifest#"$repository"/} has a [patch] or [replace] section" >&2
    status=1
  fi
done < "$work/manifests"

# No Cargo configuration where cargo reads one when it builds the workspace.
{
  find "$workspace" -path "$workspace/target" -prune -o -name .cargo -print
  for dir in "$repository/native" "$repository"; do
    if [ -e "$dir/.cargo" ]; then echo "$dir/.cargo"; fi
  done
} > "$work/configs"
while IFS= read -r config; do
  echo "check-sources: ${config#"$repository"/} is a Cargo configuration folder, which can replace a source" >&2
  status=1
done < "$work/configs"

# Upstream's lock at the pinned commit, from a local clone or fetched by its hash.
if [ $# -eq 1 ]; then
  upstream=$1
  if [ -d "$upstream" ]; then
    source_repo=$upstream
  else
    source_repo="$work/repo"
    git init --quiet "$source_repo"
    if ! git -C "$source_repo" fetch --quiet --depth 1 "$upstream" "$commit"; then
      echo "check-sources: cannot fetch $commit from $upstream" >&2
      exit 2
    fi
  fi
  if ! git -C "$source_repo" show "$commit:Cargo.lock" > "$work/upstream.lock" 2>/dev/null; then
    echo "check-sources: $upstream does not hold $commit's Cargo.lock" >&2
    exit 2
  fi
  packages "$work/upstream.lock" > "$work/upstream"
  # name<TAB>version<TAB>checksum of the registry packages of each lock.
  registry_packages() { awk -F '\t' -v r="$registry" '$3 == r { print $1 "\t" $2 "\t" $4 }' "$1" | LC_ALL=C sort; }
  registry_packages "$work/lock" > "$work/ours.reg"
  registry_packages "$work/upstream" > "$work/up.reg"
  awk -F '\t' 'NR == FNR { sum[$1 "\t" $2] = $3; next }
    ($1 "\t" $2) in sum && sum[$1 "\t" $2] != $3 { print $1 " " $2 }' "$work/up.reg" "$work/ours.reg" > "$work/changed"
  while IFS= read -r package; do
    echo "check-sources: $package has another checksum than in upstream's Cargo.lock" >&2
    status=1
  done < "$work/changed"
  cut -f1,2 "$work/ours.reg" > "$work/ours.ids"
  cut -f1,2 "$work/up.reg" > "$work/up.ids"
  LC_ALL=C comm -13 "$work/up.ids" "$work/ours.ids" | tr '\t' ' ' | sed 's/^/not in upstream'"'"'s lock: /'
  LC_ALL=C comm -23 "$work/up.ids" "$work/ours.ids" | tr '\t' ' ' | sed 's/^/only in upstream'"'"'s lock: /'
  shared=$(LC_ALL=C comm -12 "$work/up.ids" "$work/ours.ids" | wc -l | tr -d ' ')
  echo "check-sources: $(wc -l < "$work/ours.ids" | tr -d ' ') registry packages here," \
    "$shared of them in upstream's lock at ${commit:0:7}"
fi

if [ "$status" = 0 ]; then
  echo "check-sources: every package of Cargo.lock is a crate of the workspace or comes from crates.io with a" \
    "checksum; no manifest patches or replaces a source, and no Cargo configuration is in the way"
fi
exit "$status"
