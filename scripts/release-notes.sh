#!/usr/bin/env bash
# Écrit sur la sortie standard les notes (en anglais) de la version donnée, à partir de la
# section « Unreleased » de CHANGELOG.md et des commits depuis le dernier tag.
# Usage : scripts/release-notes.sh 1.2.3
set -euo pipefail
cd "$(dirname "$0")/.."
version="${1:?numéro de version attendu}"
previous=$(git describe --tags --abbrev=0 --match 'v*' 2>/dev/null || true)
highlights=$(awk '/^## /{on = ($0 == "## Unreleased"); next} on' CHANGELOG.md | sed '/./,$!d')

echo "# NetworkUtility $version"
echo
if [ -n "$highlights" ]; then
  printf '%s\n\n' "$highlights"
fi
if [ -n "$previous" ]; then
  echo "## Commits since $previous"
  echo
  git log --no-merges --invert-grep --grep='^Release v' --pretty='- %s (%h)' "$previous..HEAD"
  echo
fi
sed "s/@VERSION@/$version/" <<'NOTES'
## Downloads

Each archive contains the desktop app and the `netutil` command-line tool, both
with the version number in their names.

| Platform | File |
| --- | --- |
| macOS 11+ (Apple Silicon and Intel) | `netutil-@VERSION@-macos-universal.tar.gz` |
| Windows x64 | `netutil-@VERSION@-windows-x64.zip` |
| Windows Arm | `netutil-@VERSION@-windows-arm64.zip` |
| Linux x64 | `netutil-@VERSION@-linux-x64.tar.gz` |
| Linux Arm | `netutil-@VERSION@-linux-arm64.tar.gz` |

Verify your download against `SHA256SUMS.txt`.

The binaries are not signed with a developer certificate, so macOS and Windows show a warning the
first time you open them.
NOTES
