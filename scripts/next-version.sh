#!/usr/bin/env bash
# Affiche la prochaine version d'après le dernier tag vX.Y.Z.
# Sans tag, c'est la version de Cargo.toml. Usage : scripts/next-version.sh [patch|minor|major]
set -euo pipefail
cd "$(dirname "$0")/.."
bump="${1:-patch}"
last=$(git tag --list 'v*' | sed -nE 's/^v([0-9]+\.[0-9]+\.[0-9]+)$/\1/p' | sort -t. -k1,1n -k2,2n -k3,3n | tail -1)
if [ -z "$last" ]; then
  sed -n '/^\[workspace\.package\]/,/^$/s/^version = "\(.*\)"/\1/p' Cargo.toml
  exit
fi
IFS=. read -r major minor patch <<<"$last"
case "$bump" in
  major) echo "$((major + 1)).0.0" ;;
  minor) echo "$major.$((minor + 1)).0" ;;
  patch) echo "$major.$minor.$((patch + 1))" ;;
  *) echo "hausse inconnue : $bump" >&2; exit 1 ;;
esac
