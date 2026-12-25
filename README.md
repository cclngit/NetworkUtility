# NetworkUtility

Découvrir, identifier et piloter les équipements d'un réseau : interface graphique (GPUI) et ligne
de commande, en Rust, pour macOS, Linux et Windows.

- **Scan** sans droits administrateur : connexions TCP, table ARP, DNS inverse, UPnP.
- **Identification** : smartphones, tablettes, PC, Mac, téléviseurs, box internet, Proxmox,
  Raspberry Pi, NAS, pare-feu, objets connectés, et applications homelab ou agents IA (Jellyfin,
  Home Assistant, Ollama, Paperclip, OpenClaw…). Tous les services d'une même machine sont listés,
  port par port.
- **Tout type de réseau** : l'identification croise mDNS, NetBIOS, SMB, UPnP, WS-Discovery, le ping,
  les noms d'hôte et les fabricants. Aucune box ni marque de routeur n'est requise. « (probable) »
  signale une déduction, quand l'appareil ne dit rien de lui-même.
- **Vrais noms** : le scan demande aussi au DNS de la box ou du routeur le nom que chaque appareil
  lui a donné (« Pixel-11-de-Lea »), même si votre ordinateur utilise un autre DNS.
- **Matériel exact par SSH** : une carte Radxa, Orange Pi ou autre n'annonce souvent rien sur le
  réseau. « Identifier le matériel » lit son modèle sur la machine, sans rien modifier.
- **Inventaire** persistant, qui suit un équipement par son adresse MAC quand son IP change. Un
  équipement absent du dernier scan est gardé, grisé en bas de la liste.
- **Scan des ports** d'un équipement (65 535 ports TCP), par un bouton ou une commande.
- **Actions** : SSH, SNMP v2c, Wake-on-LAN, API HTTP.

À n'utiliser que sur des réseaux et équipements que vous administrez ou avez l'accord de tester.

## Installer

La [dernière version](https://github.com/cclngit/NetworkUtility/releases/latest) propose un
installateur par système. Il installe ensemble l'application et la commande `netutil`.

| Système | Fichier |
| --- | --- |
| Windows | `…-setup.exe`, sans droits administrateur |
| macOS 11 ou plus récent | `….pkg` |
| Debian, Ubuntu | `….deb` |
| Fedora, openSUSE | `….rpm` |

Le bouton « Mettre à jour » télécharge la version suivante, vérifie sa signature et l'installe. Les
archives `.zip` et `.tar.gz` contiennent les mêmes programmes, à utiliser sans installation.

## Compiler

[rustup](https://rustup.rs) installe la version de Rust indiquée dans `rust-toolchain.toml`.

```sh
cargo run -p netutil-gui              # interface graphique
cargo run -p netutil-cli -- --help    # ligne de commande
cargo test --workspace
```

Sous Linux, voir les paquets système dans `.github/workflows/build.yml`. Ce workflow produit les
binaires macOS universel, Windows x64 et Arm, Linux x64 et Arm (onglet Actions, « Artifacts »).
Leur nom contient le numéro de version, par exemple `netutil-gui-0.1.1.exe`.

## Publier une version

Onglet Actions → **Release** → Run workflow, ou :

```sh
gh workflow run release.yml              # 0.1.0 → 0.1.1
gh workflow run release.yml -f bump=minor
```

Le numéro augmente seul à partir du dernier tag. Les notes, en anglais, viennent de la section
« Unreleased » de `CHANGELOG.md` et des messages de commit.

### Signatures

- **Mises à jour** : le secret GitHub `UPDATE_SIGNING_KEY` (clé privée Ed25519) signe la liste des
  empreintes de chaque version. L'application contient la clé publique,
  `crates/core/update-key.der`. Gardez une copie de la clé privée : si elle est perdue, les
  versions déjà installées refuseront toutes les suivantes.
- **macOS et Windows** : sans certificat de développeur, ces systèmes affichent un avertissement à
  l'ouverture d'un installateur téléchargé. La release s'en sert dès que ces secrets existent :
  - Apple : `APPLE_CERTIFICATE` (fichier .p12 en base64, avec les certificats « Developer ID
    Application » et « Developer ID Installer »), `APPLE_CERTIFICATE_PASSWORD`, `APPLE_ID`,
    `APPLE_TEAM_ID`, `APPLE_APP_PASSWORD` ;
  - Windows (Azure Artifact Signing) : `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`,
    `AZURE_SIGNING_ENDPOINT`, `AZURE_SIGNING_ACCOUNT`, `AZURE_SIGNING_PROFILE`.

## Ligne de commande

```sh
netutil scan                                  # réseau local
netutil scan 192.168.10.0/24 --json
netutil scan 192.168.1.10-50                  # ou 192.168.1.10-192.168.2.20
netutil ports 192.168.1.20                    # les 65 535 ports TCP
netutil list
netutil rename 192.168.1.20 nas
netutil wake nas
netutil ssh nas -u admin -- uptime
netutil identify 192.168.1.11 -u radxa         # modèle exact de la carte
netutil backup routeur -u admin --profil mikrotik -o routeur.rsc
netutil snmp info switch                      # communauté : -c ou NETUTIL_COMMUNITY
netutil snmp set switch 1.3.6.1.2.1.1.6.0 "s:Baie 2"
netutil http GET https://192.168.1.30/api -k
netutil update                                # chercher une nouvelle version
```

Les écritures SNMP et HTTP demandent confirmation (`--yes` pour les scripts).

## À savoir

- L'identification repose sur ce que l'équipement publie sans authentification. Aucun mot de passe
  n'est essayé. Sans indice net, l'équipement garde seulement une grande catégorie.
- La table ARP garde quelques minutes un équipement éteint : il peut encore apparaître.
- SSH passe par le client `ssh` du système, avec vos clés, votre configuration et votre
  `known_hosts`. À la première connexion, l'interface affiche l'empreinte de l'hôte à approuver.
- Un mot de passe SSH saisi dans l'interface n'est jamais enregistré. Il est transmis à `ssh` par
  son environnement, lisible seulement par votre compte.
- La recherche de mises à jour interroge GitHub, sur demande ou au démarrage si vous l'activez.
  Rien n'est téléchargé ni installé sans votre accord.
- SNMP v2c n'est pas chiffré ; SNMP v3 n'est pas pris en charge.
- Derrière un routeur ou dans un autre VLAN, le scan reste possible, mais UPnP et WS-Discovery ne
  passent pas et l'adresse MAC est souvent inconnue : l'identification y est moins précise.
- Un appareil éteint, hors du Wi-Fi ou en veille profonde n'apparaît pas. Seul IPv4 est scanné.
- Un scan est limité à 4096 adresses, et aux adresses privées sauf `--allow-public` (CLI).

## Organisation

- `crates/core` : scan, identification, inventaire, protocoles.
- `crates/cli` : commande `netutil`.
- `crates/gui` : application GPUI.

## Licence

[MIT](LICENSE)
