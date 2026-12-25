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

Each installer sets up the desktop app and the `netutil` command-line tool together.

| Platform | Installer |
| --- | --- |
| Windows x64 | `netutil-@VERSION@-windows-x64-setup.exe` |
| Windows Arm | `netutil-@VERSION@-windows-arm64-setup.exe` |
| macOS 11+ (Apple Silicon and Intel) | `netutil-@VERSION@-macos-universal.pkg` |
| Debian, Ubuntu x64 | `netutil-@VERSION@-linux-x64.deb` |
| Debian, Ubuntu Arm | `netutil-@VERSION@-linux-arm64.deb` |
| Fedora, openSUSE x64 | `netutil-@VERSION@-linux-x64.rpm` |
| Fedora, openSUSE Arm | `netutil-@VERSION@-linux-arm64.rpm` |

The `.zip` and `.tar.gz` archives contain the same programs, to use without installing.

`SHA256SUMS.txt` lists the checksum of every file, and `SHA256SUMS.txt.sig` is its Ed25519
signature. The app checks both before it installs an update.

Unless this release was built with developer certificates, macOS and Windows show a warning the
first time you open a downloaded installer.
NOTES
