#!/usr/bin/env bash
# Installe réellement ce que scripts/installer.sh a créé et vérifie les deux programmes.
# Réservé à la CI : modifie le système. Usage : scripts/test-installer.sh linux-x64
set -euo pipefail
target="${1:?plateforme attendue}"
cd "$(dirname "$0")/.."
version=$(sed -n '/^\[workspace\.package\]/,/^\[workspace\.dep/s/^version = "\([^"]*\)".*/\1/p' Cargo.toml)
file="$PWD/netutil-$version-$target"

check() {
  local said
  said=$("$1" --version | tr -d '\r')
  [ "$said" = "netutil $version" ] || { echo "$1 annonce « $said »" >&2; exit 1; }
}

case "$target" in
  linux-*)
    sudo apt-get install -y "$file.deb"
    check /usr/bin/netutil
    # C'est ainsi que l'application reconnaît son format de paquet.
    dpkg-query -S /usr/bin/netutil-gui
    docker run --rm -v "$file.rpm:/tmp/netutil.rpm:ro" fedora:latest sh -euxc "
      dnf install -y --nogpgcheck /tmp/netutil.rpm
      test \"\$(netutil --version)\" = 'netutil $version'
      rpm -qf /usr/bin/netutil-gui
      ldd /usr/bin/netutil-gui
      ! ldd /usr/bin/netutil-gui | grep 'not found'
      # Commande utilisée par la mise à jour intégrée.
      rpm -U --nosignature --replacepkgs /tmp/netutil.rpm"
    ;;
  macos-*)
    sudo installer -pkg "$file.pkg" -target /
    check /usr/local/bin/netutil
    codesign --verify --strict /Applications/NetworkUtility.app
    test -x /Applications/NetworkUtility.app/Contents/MacOS/netutil-gui
    ;;
  windows-*)
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/test-installer.ps1 "$file-setup.exe" "$version"
    ;;
esac
echo "Installateur $target : OK"
