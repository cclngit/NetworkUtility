#!/usr/bin/env bash
# Inscrit un numéro de version partout où il figure. Usage : scripts/set-version.sh 1.2.3
set -euo pipefail
export VERSION="${1:?numéro de version attendu}"
[[ $VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "version invalide : $VERSION" >&2; exit 1; }
cd "$(dirname "$0")/.."

# \r? : Git peut convertir les fins de ligne sous Windows.
perl -0pi -e 's/(\[workspace\.package\]\r?\nversion = ")[^"]+/$1$ENV{VERSION}/ or die "Cargo.toml"' Cargo.toml
perl -0pi -e 's/(name = "netutil-(?:core|cli|gui)"\r?\nversion = ")[^"]+/$1$ENV{VERSION}/g == 3 or die "Cargo.lock"' Cargo.lock
perl -0pi -e 's/(<key>CFBundle(?:ShortVersionString|Version)<\/key><string>)[^<]+/$1$ENV{VERSION}/g == 2 or die "Info.plist"' packaging/macos/Info.plist
