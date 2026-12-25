#!/usr/bin/env bash
# Crée l'installateur de la plateforme à partir de dist/ : l'application et la ligne de commande
# s'installent ensemble. À lancer avant package.sh, qui renomme les programmes.
# Usage : scripts/installer.sh linux-x64  →  netutil-1.2.3-linux-x64.deb et .rpm
set -euo pipefail
target="${1:?plateforme attendue}"
cd "$(dirname "$0")/.."
version=$(sed -n '/^\[workspace\.package\]/,/^\[workspace\.dep/s/^version = "\([^"]*\)".*/\1/p' Cargo.toml)
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "version introuvable dans Cargo.toml" >&2; exit 1; }
out="$PWD/netutil-$version-$target"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

linux() {
  local root="$work/root" depends arch
  install -Dm755 dist/netutil dist/netutil-gui -t "$root/usr/bin"
  install -Dm644 packaging/linux/networkutility.desktop -t "$root/usr/share/applications"
  install -Dm644 LICENSE "$root/usr/share/doc/networkutility/copyright"

  # rpm d'abord : le dossier DEBIAN du paquet deb ne doit pas s'y retrouver.
  rpmbuild -bb --define "_topdir $work/rpm" --define "root $root" --define "pkgversion $version" \
    packaging/linux/networkutility.spec
  cp "$work"/rpm/RPMS/*/*.rpm "$out.rpm"

  # dpkg-shlibdeps déduit les bibliothèques requises, mais exige un debian/control.
  mkdir "$work/debian" "$root/DEBIAN"
  printf 'Source: networkutility\n\nPackage: networkutility\nArchitecture: any\n' > "$work/debian/control"
  depends=$(cd "$work" && dpkg-shlibdeps -O root/usr/bin/netutil root/usr/bin/netutil-gui | sed -n 's/^shlibs:Depends=//p')
  [ -n "$depends" ]
  arch=$(dpkg --print-architecture)
  cat > "$root/DEBIAN/control" <<CONTROL
Package: networkutility
Version: $version
Architecture: $arch
Maintainer: NetworkUtility <noreply@github.com>
Homepage: https://github.com/cclngit/NetworkUtility
Section: net
Priority: optional
Depends: $depends
Recommends: libvulkan1, pkexec | policykit-1, openssh-client, iputils-ping
Description: Discover, identify and manage network devices
 Desktop app and netutil command-line tool to discover, identify and manage the
 devices on your network.
CONTROL
  dpkg-deb --root-owner-group --build "$root" "$out.deb"
}

macos() {
  local root="$work/root" sign=() app=dist/NetworkUtility.app
  if [ -n "${APPLE_CERTIFICATE:-}" ]; then
    # Trousseau jetable, qui contient « Developer ID Application » et « Developer ID Installer ».
    local keychain="$work/sign.keychain-db" password
    password=$(uuidgen)
    base64 -d <<<"$APPLE_CERTIFICATE" > "$work/certificate.p12"
    security create-keychain -p "$password" "$keychain"
    security set-keychain-settings -lut 3600 "$keychain"
    security unlock-keychain -p "$password" "$keychain"
    security import "$work/certificate.p12" -k "$keychain" -P "$APPLE_CERTIFICATE_PASSWORD" \
      -T /usr/bin/codesign -T /usr/bin/productbuild
    security set-key-partition-list -S apple-tool:,apple: -s -k "$password" "$keychain" > /dev/null
    security list-keychains -d user -s "$keychain" login.keychain-db
    codesign --force --options runtime --timestamp --sign "Developer ID Application: " dist/netutil
    codesign --force --options runtime --timestamp --sign "Developer ID Application: " "$app"
    sign=(--sign "Developer ID Installer: " --keychain "$keychain" --timestamp)
  else
    # Signature ad hoc : obligatoire sur Apple Silicon, mais pas une notarisation.
    codesign --force --sign - dist/netutil "$app"
  fi
  codesign --verify --strict dist/netutil "$app"

  mkdir -p "$root/Applications" "$root/usr/local/bin"
  cp -R "$app" "$root/Applications/"
  cp dist/netutil "$root/usr/local/bin/"
  # Toujours dans /Applications, même si une autre copie de l'application existe ailleurs.
  pkgbuild --analyze --root "$root" "$work/components.plist"
  plutil -replace 0.BundleIsRelocatable -bool NO "$work/components.plist"
  pkgbuild --root "$root" --component-plist "$work/components.plist" --install-location / \
    --identifier io.github.cclngit.networkutility --version "$version" "$work/NetworkUtility.pkg"
  # bash 3.2 (macOS) refuse un tableau vide avec « set -u ».
  productbuild --package "$work/NetworkUtility.pkg" ${sign[@]+"${sign[@]}"} "$out.pkg"

  if [ -n "${APPLE_CERTIFICATE:-}" ]; then
    xcrun notarytool submit "$out.pkg" --wait --timeout 30m \
      --apple-id "$APPLE_ID" --team-id "$APPLE_TEAM_ID" --password "$APPLE_APP_PASSWORD"
    xcrun stapler staple "$out.pkg"
  fi
}

windows() {
  local arch=x64compatible
  [ "$target" = windows-arm64 ] && arch=arm64
  # Git Bash prendrait « /D… » pour un chemin.
  MSYS2_ARG_CONV_EXCL='*' "/c/Program Files (x86)/Inno Setup 6/ISCC.exe" /Qp \
    "/DVersion=$version" "/DTarget=$target" "/DArch=$arch" 'packaging\windows\setup.iss'
}

"${target%%-*}"
ls -l "$out"*
