#!/usr/bin/env bash
# Ajoute la version au nom des programmes de dist/, puis crée l'archive de la plateforme.
# Usage : scripts/package.sh windows-x64  →  netutil-1.2.3-windows-x64.zip
set -euo pipefail
target="${1:?plateforme attendue}"
cd "$(dirname "$0")/.."
version=$(sed -n '/^\[workspace\.package\]/,/^\[workspace\.dep/s/^version = "\([^"]*\)".*/\1/p' Cargo.toml)
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "version introuvable dans Cargo.toml" >&2; exit 1; }

# L'extension est explicite : Git Bash confond « netutil » et « netutil.exe ».
ext=
case "$target" in windows-*) ext=.exe ;; esac
mv "dist/netutil$ext" "dist/netutil-$version$ext"
case "$target" in
  macos-*) mv dist/NetworkUtility.app "dist/NetworkUtility-$version.app" ;;
  *) mv "dist/netutil-gui$ext" "dist/netutil-gui-$version$ext" ;;
esac

# Le programme doit démarrer et annoncer la version inscrite dans son nom.
said=$("./dist/netutil-$version$ext" --version | tr -d '\r')
[ "$said" = "netutil $version" ] || { echo "netutil-$version$ext annonce « $said »" >&2; exit 1; }

# Une archive conserve les droits d'exécution, que les artefacts GitHub perdent.
cp README.md LICENSE dist/
case "$target" in
  windows-*) (cd dist && 7z a "../netutil-$version-$target.zip" .) ;;
  *) tar -czf "netutil-$version-$target.tar.gz" -C dist . ;;
esac
ls -l dist "netutil-$version-$target".*
