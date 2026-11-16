#!/usr/bin/env bash
# A release is built only from a tag that names the version Cargo.toml
# declares, so the signed binary's `--version` is its tag's.
#
# Usage: check-tag.sh <tag>   (run from the repository root)
set -euo pipefail

tag="${1:?usage: check-tag.sh <tag>}"
version="$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)"
if [ -z "$version" ]; then
  echo "Cargo.toml declares no version" >&2
  exit 1
fi
if [ "$tag" != "v$version" ]; then
  echo "the tag $tag does not name the version Cargo.toml declares, v$version" >&2
  exit 1
fi
echo "the tag $tag names the version Cargo.toml declares"
