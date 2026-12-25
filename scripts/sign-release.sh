#!/usr/bin/env bash
# Signe la liste des empreintes d'une release avec la clé privée UPDATE_SIGNING_KEY (PEM, Ed25519),
# et vérifie le résultat avec la clé publique inscrite dans l'application.
# Usage : scripts/sign-release.sh SHA256SUMS.txt  →  SHA256SUMS.txt.sig
set -euo pipefail
file="${1:?fichier attendu}"
: "${UPDATE_SIGNING_KEY:?secret absent : la mise à jour intégrée refuserait cette version}"
public="$(dirname "$0")/../crates/core/update-key.der"
umask 077
key=$(mktemp)
trap 'rm -f "$key"' EXIT
printf '%s\n' "$UPDATE_SIGNING_KEY" > "$key"
openssl pkeyutl -sign -rawin -inkey "$key" -in "$file" -out "$file.sig"
openssl pkeyutl -verify -rawin -pubin -keyform DER -inkey "$public" -in "$file" -sigfile "$file.sig"
chmod 644 "$file.sig"
