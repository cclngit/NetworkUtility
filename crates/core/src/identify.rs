//! Reconnaissance du modèle ou du rôle d'un équipement.
//!
//! On ne lit que ce que l'équipement publie sans authentification : bannière SSH, page
//! d'accueil web, descriptions UPnP et mDNS, noms NetBIOS et SMB. Aucun identifiant n'est essayé.
//! Une déduction fragile porte la mention « probable ».

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
    time::{Duration, Instant},
};

use anyhow::Result;
use futures::{StreamExt, future::join_all, stream};
use reqwest::{Client, Url, redirect::Policy};
use tokio::{io::AsyncReadExt, net::TcpStream, time::timeout};

use crate::{
    device::{DeviceKind, Endpoint, Mac},
    hints,
    mdns::{Announce, Service},
    net::{self, IpRange},
    services::{self, SERVICES, SOFTWARE, Web},
    windows::{self, NetBios, Smb, Wsd},
};

const MAX_PAGE: usize = 64 * 1024;
/// Ports où chercher une API compatible OpenAI quand la page d'accueil ne dit rien.
const MODEL_API_PORTS: &[u16] = &[1234, 4000, 8000, 8080];

/// Page d'accueil web la plus probable d'un équipement, d'après ses ports ouverts.
pub fn web_url(ip: Ipv4Addr, ports: &[u16]) -> String {
    match SERVICES.iter().find(|s| s.web != Web::No && ports.contains(&s.port)) {
        Some(s) => page_url(ip, s.port, s.web),
        None => format!("http://{ip}/"),
    }
}

fn page_url(ip: Ipv4Addr, port: u16, web: Web) -> String {
    match (port, web) {
        (80, _) => format!("http://{ip}/"),
        (443, _) => format!("https://{ip}/"),
        (_, Web::Https) => format!("https://{ip}:{port}/"),
        _ => format!("http://{ip}:{port}/"),
    }
}

#[derive(Clone, Debug, Default)]
pub struct Page {
    pub port: u16,
    pub title: String,
    pub server: String,
    /// Domaine annoncé par l'authentification HTTP ; contient souvent le modèle.
    pub realm: String,
    /// Début de la réponse quand elle n'a pas de titre (API, texte brut).
    pub text: String,
    /// Logiciel reconnu à son API de modèles.
    pub model_api: Option<&'static str>,
}

#[derive(Clone, Debug, Default)]
pub struct Upnp {
    pub friendly_name: String,
    pub manufacturer: String,
    pub model: String,
    /// Passerelle internet au sens UPnP.
    pub gateway: bool,
    /// Téléviseur, enceinte ou autre lecteur.
    pub media: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Evidence<'a> {
    pub gateway: bool,
    pub mac: Option<Mac>,
    pub vendor: Option<&'a str>,
    pub hostname: Option<&'a str>,
    pub ports: &'a [u16],
    pub ssh_banner: Option<String>,
    pub pages: Vec<Page>,
    pub upnp: Option<Upnp>,
    pub mdns: Announce,
    pub netbios: Option<NetBios>,
    pub smb: Option<Smb>,
    pub wsd: Option<Wsd>,
    pub ttl: Option<u8>,
    /// Modèle lu dans l'API publique d'un téléviseur ou d'un Chromecast.
    pub media_model: Option<String>,
    /// La machine qui exécute ce programme.
    pub this_machine: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Identity {
    pub model: String,
    pub kind: DeviceKind,
    pub clue: String,
}

use DeviceKind::{Computer, Iot, Media, Mobile, Network, Printer};

/// Fin des étiquettes déduites d'indices fragiles ; un scan ultérieur ne les préfère jamais à
/// une identification sûre.
const PROBABLE: &str = " (probable)";

pub(crate) fn is_probable(model: &str) -> bool {
    model.ends_with(PROBABLE)
}

const ANDROID: &str = "Android (smartphone ou tablette)";
/// Étiquettes sûres mais vagues : un nom d'appareil parlant les précise.
const VAGUE: [&str; 6] = [
    ANDROID,
    "Smartphone Android",
    "Tablette Android",
    "Ordinateur (Quick Share)",
    "iPhone ou iPad",
    "Appareil Apple",
];

/// Précision d'une étiquette, de la supposition au modèle.
pub(crate) fn precision(model: Option<&str>) -> u8 {
    match model {
        None => 0,
        Some(m) if is_probable(m) => 1,
        Some(ANDROID) => 2,
        Some(m) if VAGUE.contains(&m) => 3,
        Some(_) => 4,
    }
}

/// Motifs cherchés (en minuscules) dans le titre, l'en-tête Server, le domaine et l'UPnP.
/// L'ordre compte : le premier trouvé l'emporte.
const PRODUCTS: &[(&str, &str, DeviceKind)] = &[
    ("proxmox virtual environment", "Proxmox VE", Computer),
    ("pve-api-daemon", "Proxmox VE", Computer),
    ("proxmox backup server", "Proxmox Backup Server", Computer),
    ("vmware esxi", "VMware ESXi", Computer),
    ("home assistant", "Home Assistant", Iot),
    ("synology", "NAS Synology", Computer),
    ("diskstation", "NAS Synology", Computer),
    ("qnap", "NAS QNAP", Computer),
    ("truenas", "TrueNAS", Computer),
    ("openmediavault", "NAS OpenMediaVault", Computer),
    ("unraid", "Unraid", Computer),
    ("pi-hole", "Pi-hole", Computer),
    ("octoprint", "OctoPrint (imprimante 3D)", Printer),
    ("freebox", "Box internet (Freebox)", Network),
    ("livebox", "Box internet (Livebox)", Network),
    ("bbox", "Box internet (Bbox)", Network),
    ("sfr box", "Box internet (SFR)", Network),
    ("neufbox", "Box internet (SFR)", Network),
    ("fritz!box", "Box internet (FRITZ!Box)", Network),
    ("internet-box", "Box internet (Swisscom)", Network),
    ("internet box", "Box internet (Swisscom)", Network),
    ("speedport", "Box internet (Speedport)", Network),
    ("connect box", "Box internet (Connect Box)", Network),
    ("opnsense", "Pare-feu OPNsense", Network),
    ("pfsense", "Pare-feu pfSense", Network),
    ("fortigate", "Pare-feu FortiGate", Network),
    ("routeros", "Routeur MikroTik", Network),
    ("openwrt", "Routeur OpenWrt", Network),
    ("luci - ", "Routeur OpenWrt", Network),
    ("unifi", "Ubiquiti UniFi", Network),
    ("edgeos", "Ubiquiti EdgeOS", Network),
    ("philips hue", "Pont Philips Hue", Iot),
    ("hue bridge", "Pont Philips Hue", Iot),
    ("shelly", "Shelly", Iot),
    ("tasmota", "Tasmota", Iot),
    ("sonos", "Sonos", Media),
    ("chromecast", "Chromecast", Media),
    ("roku", "Roku", Media),
];

/// Bannières SSH : ce que le système dit de lui-même.
const SSH_BANNERS: &[(&str, &str, DeviceKind)] = &[
    ("rosssh", "Routeur MikroTik", Network),
    ("ssh-2.0-cisco", "Équipement Cisco", Network),
    ("raspbian", "Raspberry Pi", Computer),
    ("openssh_for_windows", "PC Windows", Computer),
    ("ubuntu", "Linux (Ubuntu)", Computer),
    ("debian", "Linux (Debian)", Computer),
    ("freebsd", "FreeBSD", Computer),
];

/// Fabricants dont le nom suffit à qualifier l'équipement.
const VENDORS: &[(&str, &str, DeviceKind)] = &[
    ("synology", "NAS Synology", Computer),
    ("qnap", "NAS QNAP", Computer),
    ("freebox", "Box internet (Freebox)", Network),
    ("proxmox server", "Machine virtuelle Proxmox", Computer),
    ("vmware", "Machine virtuelle VMware", Computer),
    ("pcs systemtechnik", "Machine virtuelle VirtualBox", Computer),
    ("sonos", "Sonos", Media),
    ("espressif", "Objet connecté (ESP)", Iot),
    ("signify", "Éclairage Philips Hue", Iot),
    ("philips lighting", "Éclairage Philips Hue", Iot),
    ("nintendo", "Console Nintendo", Media),
    ("sony interactive", "PlayStation", Media),
];

/// Logiciel reconnu sur une page, et s'il s'agit d'un outil IA.
fn page_software(page: &Page) -> Option<(&'static str, bool)> {
    if page.server.starts_with("AirTunes") {
        return None;
    }
    let text = format!("{} | {} | {} | {}", page.title, page.server, page.realm, page.text).to_lowercase();
    let named = SOFTWARE.iter().find(|(word, ..)| services::contains_word(&text, word));
    named
        .map(|(_, name, ai)| (*name, *ai))
        .or(page.model_api.map(|name| (name, true)))
        .or_else(|| services::app_in_title(&page.title).map(|name| (name, false)))
}

/// Logiciels reconnus sur les pages web, avec leur appartenance aux outils IA.
fn software(pages: &[Page]) -> Vec<(&'static str, bool)> {
    let mut found = Vec::new();
    for hit in pages.iter().filter_map(page_software) {
        if !found.contains(&hit) {
            found.push(hit);
        }
    }
    found
}

/// Nomme ce qui répond sur chaque port ouvert.
pub fn endpoints(ports: &[u16], pages: &[Page]) -> Vec<Endpoint> {
    let name = |port: u16| {
        let page = pages.iter().find(|p| p.port == port)?;
        if page.server.starts_with("AirTunes") {
            return Some(("AirPlay".to_owned(), true));
        }
        let product = || {
            let text = format!("{} | {} | {}", page.title, page.server, page.realm).to_lowercase();
            PRODUCTS
                .iter()
                .find(|(p, ..)| text.contains(p))
                .map(|(_, name, _)| *name)
        };
        if let Some(known) = page_software(page).map(|(name, _)| name).or_else(product) {
            return Some((known.to_owned(), true));
        }
        (!page.title.is_empty()).then(|| (format!("« {} »", page.title), false))
    };
    let endpoint = |&port: &u16| {
        let (name, recognized) = name(port).unwrap_or_else(|| (services::name(port).to_owned(), false));
        Endpoint { port, name, recognized }
    };
    ports.iter().map(endpoint).collect()
}

/// Cartes reconnues au début de leur nom d'hôte ; Radxa OS et les autres images d'usine donnent
/// le nom du produit (`rock-5b`, `radxa-zero3`…).
const BOARDS: &[(&str, &str)] = &[
    ("raspberrypi", "Raspberry Pi"),
    ("rockpro64", "PINE64"),
    ("pine64", "PINE64"),
    ("radxa", "Radxa"),
    ("rock-pi", "Radxa"),
    ("rockpi", "Radxa"),
    ("rock-3", "Radxa"),
    ("rock-4", "Radxa"),
    ("rock-5", "Radxa"),
    ("rock-s0", "Radxa"),
    ("rock3", "Radxa"),
    ("rock4", "Radxa"),
    ("rock5", "Radxa"),
    ("orangepi", "Orange Pi"),
    ("orange-pi", "Orange Pi"),
    ("bananapi", "Banana Pi"),
    ("nanopi", "NanoPi"),
    ("odroid", "ODROID"),
    ("khadas", "Khadas"),
    ("jetson", "NVIDIA Jetson"),
    ("beaglebone", "BeagleBone"),
];

/// Carte (SBC) déduite du fabricant, du nom d'hôte ou du nom de nœud Proxmox.
fn board(e: &Evidence<'_>) -> Option<(String, String)> {
    let vendor = e.vendor.unwrap_or_default().to_lowercase();
    for (word, name) in [("raspberry pi", "Raspberry Pi"), ("xunlong", "Orange Pi")] {
        if vendor.contains(word) {
            return Some((name.into(), "fabricant de la carte réseau".into()));
        }
    }
    let node = e
        .pages
        .iter()
        .find_map(|p| p.title.strip_suffix(" - Proxmox Virtual Environment"));
    e.hostname.into_iter().chain(node).find_map(|host| {
        let lower = host.to_lowercase();
        let (_, name) = BOARDS.iter().find(|(prefix, _)| lower.starts_with(prefix))?;
        let name = rock_model(&lower).unwrap_or_else(|| (*name).to_owned());
        Some((name, format!("nom d'hôte : {host}")))
    })
}

/// Modèle d'une carte ROCK : « rock-5c », ou « rock-5c1 » si les cartes sont numérotées.
fn rock_model(host: &str) -> Option<String> {
    let rest = host.strip_prefix("rock")?.trim_start_matches('-');
    let (pi, rest) = match rest.strip_prefix("pi") {
        Some(rest) => ("Pi ", rest.trim_start_matches('-')),
        None => ("", rest),
    };
    let mut chars = rest.chars();
    let number = chars.next().filter(char::is_ascii_digit)?;
    let letter = chars.next().filter(char::is_ascii_lowercase)?;
    // « rock-5-itx » ou « rock-5server » ne donnent pas de lettre de modèle.
    let ends = chars.next().is_none_or(|c| !c.is_ascii_lowercase());
    ends.then(|| format!("Radxa ROCK {pi}{number}{}", letter.to_ascii_uppercase()))
}

pub fn identify(e: &Evidence<'_>) -> Option<Identity> {
    let mut found = role(e);
    // Des services reconnus décrivent mieux une machine que « Linux » ou « PC ».
    let services = software(&e.pages);
    let generic = found
        .as_ref()
        .is_none_or(|f| f.model.starts_with("Linux") || f.model == "FreeBSD" || is_probable(&f.model));
    if generic && !services.is_empty() {
        let role = if services.iter().any(|(_, ai)| *ai) {
            "Serveur IA"
        } else {
            "Serveur homelab"
        };
        let names: Vec<_> = services.iter().map(|(name, _)| *name).collect();
        found = Some(identity(
            role,
            Computer,
            &format!("services reconnus : {}", names.join(", ")),
        ));
    }
    // Le matériel complète le rôle : « Home Assistant · Raspberry Pi ».
    if let Some((board, clue)) = board(e) {
        match &mut found {
            Some(f) if f.model.starts_with("Linux") || f.model.starts_with(&board) || is_probable(&f.model) => {
                *f = identity(&board, Computer, &clue);
            }
            Some(f) => {
                f.model = format!("{} · {board}", f.model);
                f.clue = format!("{} ; {clue}", f.clue);
            }
            None => found = Some(identity(&board, Computer, &clue)),
        }
    }
    if e.gateway {
        match &mut found {
            Some(f) if f.model.starts_with("Box internet") => {}
            Some(f) if is_probable(&f.model) => *f = router(e),
            Some(f) if f.kind == Network => f.model += " · passerelle",
            Some(f) => {
                f.model += " · passerelle";
                f.kind = Network;
            }
            None => found = Some(router(e)),
        }
    }
    if e.this_machine {
        let mut this = found.unwrap_or_else(|| {
            let system = match std::env::consts::OS {
                "macos" => "Mac",
                "windows" => "PC Windows",
                _ => "PC Linux",
            };
            identity(system, Computer, "")
        });
        this.clue = format!("cet ordinateur ; {}", this.clue);
        this.clue = this.clue.trim_end_matches(" ; ").to_owned();
        found = Some(this);
    }
    found
}

fn router(e: &Evidence<'_>) -> Identity {
    // Le fabricant aide à reconnaître la box quand elle ne dit rien d'elle-même.
    let model = match e.vendor {
        Some(v) => format!("Box ou routeur ({})", clean(v)),
        None => "Box ou routeur".into(),
    };
    identity(&model, Network, "passerelle par défaut du réseau")
}

fn identity(model: &str, kind: DeviceKind, clue: &str) -> Identity {
    Identity {
        model: model.into(),
        kind,
        clue: clue.into(),
    }
}

fn role(e: &Evidence<'_>) -> Option<Identity> {
    let search = |table: &[(&str, &str, DeviceKind)], text: &str, clue: &str| {
        let text = text.to_lowercase();
        table
            .iter()
            .find(|(p, ..)| text.contains(p))
            .map(|(_, model, kind)| identity(model, *kind, clue))
    };

    for page in &e.pages {
        for (text, clue) in [
            (&page.title, "titre de la page web"),
            (&page.server, "serveur web"),
            (&page.realm, "authentification web"),
        ] {
            if let Some(found) = search(PRODUCTS, text, &format!("{clue} : « {text} »")) {
                return Some(found);
            }
        }
    }
    if let Some(u) = &e.upnp {
        let text = format!("{} {} {}", u.manufacturer, u.model, u.friendly_name);
        let clue = format!("UPnP : « {} »", text.trim());
        if let Some(found) = search(PRODUCTS, &text, &clue) {
            return Some(found);
        }
    }
    if let Some(model) = &e.media_model {
        return Some(identity(model, Media, "API publique de l'appareil"));
    }
    let named = || {
        names(e).find_map(|name| {
            let (model, kind) = hints::from_name(name)?;
            Some(identity(&model, kind, &format!("nom de l'appareil : {name}")))
        })
    };
    if let Some(found) = announced(&e.mdns) {
        let better = named().filter(|n| precision(Some(&n.model)) > precision(Some(&found.model)));
        return Some(better.unwrap_or(found));
    }
    if let Some(u) = &e.upnp {
        let clue = format!("UPnP : « {} {} »", u.manufacturer, u.model);
        // Description fournie par l'équipement lui-même.
        let name = if u.model.is_empty() { &u.friendly_name } else { &u.model };
        if !name.is_empty() {
            let model = if name.to_lowercase().contains(&u.manufacturer.to_lowercase()) {
                name.clone()
            } else {
                format!("{} {name}", u.manufacturer)
            };
            return Some(if u.gateway {
                identity(&format!("Box internet ({model})"), Network, &clue)
            } else {
                let kind = if u.media {
                    Media
                } else {
                    DeviceKind::guess(e.ports, e.vendor)
                };
                identity(&model, kind, &clue)
            });
        }
    }
    if let Some(found) = windows_pc(e) {
        return Some(found);
    }
    if let Some(found) = named() {
        return Some(found);
    }
    let vendor = e.vendor.unwrap_or_default();
    if let Some(found) = search(VENDORS, vendor, &format!("fabricant : {vendor}")) {
        return Some(found);
    }
    if e.mac.is_some_and(|m| m.0[..3] == [0x52, 0x54, 0x00]) {
        return Some(identity("Machine virtuelle QEMU/KVM", Computer, "préfixe MAC 52:54:00"));
    }
    if let Some(banner) = &e.ssh_banner
        && let Some(found) = search(SSH_BANNERS, banner, &format!("bannière SSH : « {banner} »"))
    {
        return Some(found);
    }
    let has = |port: u16| e.ports.contains(&port);
    if has(62078) {
        return Some(identity("iPhone ou iPad", Mobile, "port 62078 (synchronisation Apple)"));
    }
    if has(8009) && has(8008) {
        return Some(identity("Appareil Google Cast", Media, "ports 8008 et 8009"));
    }
    if has(3389) && has(445) {
        return Some(identity("PC Windows", Computer, "ports 445 et 3389"));
    }
    // 9100 avec SSH est plutôt Node Exporter sur un serveur.
    if has(9100) && !has(22) {
        let model = if vendor.is_empty() {
            "Imprimante".into()
        } else {
            format!("Imprimante ({})", clean(vendor))
        };
        return Some(identity(&model, Printer, "port 9100 (impression)"));
    }
    guess(e)
}

/// Noms que l'équipement se donne, du plus fiable au moins fiable.
fn names<'a>(e: &'a Evidence<'_>) -> impl Iterator<Item = &'a str> {
    let labels = e.mdns.services.iter().map(|s| s.label.as_str());
    e.hostname
        .into_iter()
        .chain(e.netbios.as_ref().map(|n| n.name.as_str()))
        .chain(e.smb.as_ref().map(|s| s.name.as_str()))
        .chain(e.wsd.as_ref().and_then(|w| w.name.as_deref()))
        .chain(e.upnp.as_ref().map(|u| u.friendly_name.as_str()))
        .chain(labels)
}

/// Services mDNS qui suffisent à qualifier un appareil, du plus précis au plus général.
#[rustfmt::skip]
const ANNOUNCED: &[(&str, &str, DeviceKind)] = &[
    ("_androidtvremote2._tcp", "Android TV", Media),
    ("_amzn-wplay._tcp", "Amazon Fire TV", Media),
    ("_sonos._tcp", "Sonos", Media),
    ("_viziocast._tcp", "Téléviseur Vizio", Media),
    ("_hue._tcp", "Pont Philips Hue", Iot),
    ("_shelly._tcp", "Shelly", Iot),
    ("_wled._tcp", "WLED", Iot),
    ("_miio._udp", "Objet connecté Xiaomi", Iot),
    ("_nanoleafapi._tcp", "Nanoleaf", Iot),
    ("_axis-video._tcp", "Caméra Axis", Iot),
    ("_octoprint._tcp", "OctoPrint (imprimante 3D)", Printer),
    ("_apple-mobdev2._tcp", "iPhone ou iPad", Mobile),
    ("_adb-tls-connect._tcp", "Android (débogage sans fil actif)", Mobile),
    ("_nearbypresence._tcp", ANDROID, Mobile),
    ("_dosvc._tcp", "PC Windows", Computer),
    ("_nvstream._tcp", "PC de jeu (NVIDIA GameStream)", Computer),
    ("_ipp._tcp", "Imprimante", Printer),
    ("_ipps._tcp", "Imprimante", Printer),
    ("_printer._tcp", "Imprimante", Printer),
    ("_pdl-datastream._tcp", "Imprimante", Printer),
    ("_matter._tcp", "Objet connecté Matter", Iot),
    ("_matterc._udp", "Objet connecté Matter", Iot),
    ("_spotify-connect._tcp", "Enceinte ou lecteur Spotify", Media),
];

/// Ce que l'appareil dit de lui-même par mDNS.
fn announced(announce: &Announce) -> Option<Identity> {
    let of = |kind: &str| {
        announce
            .services
            .iter()
            .filter(move |s| s.kind == kind)
            .collect::<Vec<_>>()
    };
    let clue = |s: &Service, detail: &str| format!("mDNS {} : « {detail} »", s.kind);

    if let Some((s, model)) = of("_googlecast._tcp").into_iter().find_map(|s| Some((s, s.get("md")?))) {
        return Some(identity(
            &model,
            Media,
            &clue(s, &s.get("fn").unwrap_or_else(|| s.label.clone())),
        ));
    }
    // Samba se déclare « MacPro » ou « Xserve » pour l'icône du Finder : son `_device-info` ne
    // compte que si un vrai service Apple l'accompagne.
    const APPLE: [&str; 5] = [
        "_companion-link._tcp",
        "_airplay._tcp",
        "_raop._tcp",
        "_remotepairing._tcp",
        "_apple-mobdev2._tcp",
    ];
    let apple = announce.services.iter().any(|s| APPLE.contains(&s.kind.as_str()));
    let model = |s: &Service| ["model", "rpMd", "am"].iter().find_map(|key| s.get(key));
    if apple {
        for s in &announce.services {
            if let Some(id) = model(s)
                && let Some((name, kind)) = hints::apple_model(&id)
            {
                return Some(identity(&name, kind, &clue(s, &id)));
            }
        }
        for s in announce.services.iter().filter(|s| APPLE.contains(&s.kind.as_str())) {
            // Enceintes et téléviseurs d'autres marques compatibles AirPlay.
            if s.kind == "_airplay._tcp"
                && let Some(model) = s.get("model")
            {
                let maker = s.get("manufacturer").unwrap_or_default();
                return Some(identity(format!("{maker} {model}").trim(), Media, &clue(s, &s.label)));
            }
            if let Some((name, kind)) = hints::from_name(&s.label) {
                return Some(identity(&name, kind, &clue(s, &s.label)));
            }
        }
    }
    for s in &announce.services {
        let printer = ["_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp"].contains(&s.kind.as_str());
        if printer && let Some(model) = s.get("ty") {
            return Some(identity(&model, Printer, &clue(s, &s.label)));
        }
        match s.kind.as_str() {
            "_esphomelib._tcp" => {
                let name = s.get("friendly_name").unwrap_or_else(|| s.label.clone());
                return Some(identity(
                    &format!("ESPHome « {name} »"),
                    Iot,
                    &clue(s, &s.get("board").unwrap_or_default()),
                ));
            }
            "_hap._tcp" => {
                let model = s.get("md").unwrap_or_else(|| s.label.clone());
                let category = homekit(&s.get("ci").unwrap_or_default());
                return Some(identity(&format!("{model} ({category})"), Iot, &clue(s, &s.label)));
            }
            "_fc9f5ed42c8a._tcp" => {
                if let Some((label, kind)) = s.get("n").and_then(|n| quick_share(&n)) {
                    return Some(identity(label, kind, "type annoncé par Quick Share"));
                }
            }
            "_fbx-api._tcp" => {
                let model = s.get("box_model_name").unwrap_or_else(|| "Freebox".into());
                return Some(identity(
                    &format!("Box internet ({model})"),
                    Network,
                    &clue(s, &s.label),
                ));
            }
            "_device-info._tcp" if s.get("model").as_deref() == Some("fbxwmr") => {
                return Some(identity("Répéteur Wi-Fi Freebox", Network, &clue(s, &s.label)));
            }
            _ => {}
        }
    }
    let service = ANNOUNCED
        .iter()
        .find_map(|(kind, model, class)| Some((of(kind).first().copied()?, model, class)));
    if let Some((s, model, kind)) = service {
        return Some(identity(model, *kind, &clue(s, &s.label)));
    }
    let s = announce.services.iter().find(|s| APPLE.contains(&s.kind.as_str()))?;
    Some(identity("Appareil Apple", Computer, &clue(s, &s.label)))
}

/// Catégories d'accessoires HomeKit.
fn homekit(category: &str) -> &'static str {
    match category {
        "2" => "pont HomeKit",
        "3" => "ventilateur",
        "5" => "ampoule",
        "6" => "serrure",
        "7" => "prise",
        "8" => "interrupteur",
        "9" => "thermostat",
        "10" => "capteur",
        "11" => "alarme",
        "14" => "volet",
        "17" => "caméra",
        "18" => "sonnette",
        "19" => "purificateur",
        "26" => "enceinte",
        "31" => "téléviseur",
        _ => "accessoire HomeKit",
    }
}

/// Type d'appareil publié par Quick Share : trois bits du premier octet, codé en base64.
fn quick_share(info: &str) -> Option<(&'static str, DeviceKind)> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let digit = |i: usize| {
        let c = info.as_bytes().get(i)?;
        ALPHABET.iter().position(|a| a == c)
    };
    let first = digit(0)? << 2 | digit(1)? >> 4;
    match first >> 1 & 7 {
        1 => Some(("Smartphone Android", Mobile)),
        2 => Some(("Tablette Android", Mobile)),
        3 => Some(("Ordinateur (Quick Share)", Computer)),
        _ => None,
    }
}

fn windows_pc(e: &Evidence<'_>) -> Option<Identity> {
    // NAS et box imitent les services de Windows pour apparaître dans son explorateur. Samba ne
    // donne pas d'adresse MAC en NetBIOS, et Linux répond au ping avec un TTL de 64 au plus.
    let imitation = e.ttl.is_some_and(|ttl| ttl <= 64) || e.netbios.as_ref().is_some_and(|n| n.mac.is_none());
    if let Some(smb) = e.smb.as_ref().filter(|s| !imitation && s.is_windows()) {
        let clue = format!("partage de fichiers : {} (build {})", smb.name, smb.build);
        return Some(identity(
            &format!("PC {}", windows::edition(smb.build)),
            Computer,
            &clue,
        ));
    }
    if let Some(wsd) = &e.wsd {
        if wsd.computer && !imitation {
            let name = wsd.name.as_deref().unwrap_or("ordinateur");
            return Some(identity("PC Windows", Computer, &format!("WS-Discovery : {name}")));
        }
        if wsd.camera {
            return Some(identity("Caméra réseau (ONVIF)", Iot, "WS-Discovery"));
        }
        if wsd.printer {
            return Some(identity("Imprimante", Printer, "WS-Discovery"));
        }
    }
    if let Some(n) = e.netbios.as_ref().filter(|_| !imitation) {
        return Some(identity("PC Windows", Computer, &format!("NetBIOS : {}", n.name)));
    }
    // Partage des mises à jour, propre à Windows. Son pare-feu bloque souvent le ping.
    if e.ports.contains(&7680) && !imitation {
        return Some(identity(
            "PC Windows",
            Computer,
            "port 7680 : partage des mises à jour de Windows",
        ));
    }
    let port = [5357, 135].into_iter().find(|p| e.ports.contains(p))?;
    is_windows_ttl(e.ttl).then(|| identity("PC Windows", Computer, &format!("port {port} et réponse au ping")))
}

/// Windows part de 128 ; chaque routeur traversé retire 1.
fn is_windows_ttl(ttl: Option<u8>) -> bool {
    ttl.is_some_and(|ttl| (100..=128).contains(&ttl))
}

/// Dernier recours, quand l'appareil ne dit rien : fabricant, adresse aléatoire et ping.
fn guess(e: &Evidence<'_>) -> Option<Identity> {
    let probable = |model: &str, kind, clue: &str| Some(identity(&format!("{model}{PROBABLE}"), kind, clue));
    if let Some(vendor) = e.vendor {
        let clue = format!("fabricant : {vendor}");
        if let Some((model, kind)) = hints::from_vendor(vendor) {
            return probable(model, kind, &clue);
        }
        let kind = DeviceKind::guess(e.ports, e.vendor);
        let what = match kind {
            Network => "Équipement réseau",
            Computer => "Ordinateur ou serveur",
            Printer => "Imprimante",
            Iot => "Objet connecté",
            _ => "Appareil",
        };
        return probable(&format!("{what} {}", clean(vendor)), kind, &clue);
    }
    if is_windows_ttl(e.ttl) {
        return probable("PC Windows", Computer, "réponse au ping propre à Windows");
    }
    // Téléphones, tablettes et PC récents cachent leur adresse MAC ; un serveur, lui, offre des
    // services. 62078 et 7000 sont propres aux appareils Apple.
    let serves = e.ports.iter().any(|p| ![62078, 7000, 49152].contains(p));
    if e.mac.is_some_and(Mac::is_local) && !serves {
        return probable("Smartphone ou tablette", Mobile, "adresse MAC aléatoire, aucun service");
    }
    (!e.ports.is_empty()).then(|| {
        let kind = DeviceKind::guess(e.ports, None);
        let (what, kind) = match kind {
            DeviceKind::Unknown | Computer => ("Ordinateur ou serveur", Computer),
            other => (other.label(), other),
        };
        identity(&format!("{what}{PROBABLE}"), kind, "ports ouverts")
    })
}

/// API que certains téléviseurs et lecteurs ouvrent à tout le réseau local.
const MEDIA_APIS: &[(u16, &str, &[&str])] = &[
    (8008, "setup/eureka_info?params=name,detail", &["detail", "model_name"]),
    (8001, "api/v2/", &["device", "modelName"]),
];

pub async fn media_model(ip: Ipv4Addr, ports: &[u16], client: &Client) -> Option<String> {
    let (port, path, keys) = MEDIA_APIS.iter().find(|(port, ..)| ports.contains(port))?;
    let response = client.get(format!("http://{ip}:{port}/{path}")).send().await.ok()?;
    let json: serde_json::Value = serde_json::from_str(&read_limited(response.error_for_status().ok()?).await).ok()?;
    let model = keys.iter().try_fold(&json, |value, key| value.get(key))?;
    let model = clean(model.as_str()?);
    match port {
        8001 => Some(format!("Téléviseur Samsung {model}")),
        _ => Some(model),
    }
    .filter(|m| !m.is_empty())
}

/// Texte venu du réseau : une ligne, sans caractère de contrôle, de longueur raisonnable.
pub(crate) fn clean(text: &str) -> String {
    let text: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let text = text
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&");
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(80)
        .collect()
}

/// Contenu de la première balise `name`, sans analyse complète du document.
fn tag(text: &str, name: &str) -> String {
    // ASCII seulement : les positions restent valables dans le texte d'origine.
    let lower = text.to_ascii_lowercase();
    let name = name.to_ascii_lowercase();
    let find = || {
        let mut from = 0;
        loop {
            let open = from + lower[from..].find(&format!("<{name}"))? + 1 + name.len();
            if lower[open..].starts_with(['>', ' ', '\n', '\t', '\r']) {
                let start = open + lower[open..].find('>')? + 1;
                let end = start + lower[start..].find("</")?;
                return Some(clean(&text[start..end]));
            }
            from = open;
        }
    };
    find().unwrap_or_default()
}

/// Client réservé à la lecture anonyme de pages : il accepte les certificats auto-signés, car
/// rien de confidentiel n'est envoyé, et ne suit une redirection que vers le même équipement.
pub fn web_client() -> Result<Client> {
    let same_host = Policy::custom(|attempt| {
        let origin = attempt.previous().first().and_then(|u| u.host_str().map(str::to_owned));
        if attempt.previous().len() <= 3 && attempt.url().host_str().map(str::to_owned) == origin {
            attempt.follow()
        } else {
            attempt.stop()
        }
    });
    Ok(Client::builder()
        .timeout(Duration::from_secs(4))
        .connect_timeout(Duration::from_secs(2))
        .redirect(same_host)
        .no_proxy()
        .danger_accept_invalid_certs(true)
        .build()?)
}

pub(crate) async fn read_limited(mut response: reqwest::Response) -> String {
    let mut bytes = Vec::new();
    while bytes.len() < MAX_PAGE
        && let Ok(Some(chunk)) = response.chunk().await
    {
        bytes.extend_from_slice(&chunk);
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

async fn fetch_page(client: &Client, url: String) -> Option<Page> {
    let response = client.get(url).send().await.ok()?;
    let header = |name: &str| {
        response
            .headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(clean)
            .unwrap_or_default()
    };
    let (server, realm) = (header("server"), header("www-authenticate"));
    let body = read_limited(response).await;
    let title = tag(&body, "title");
    let text = if title.is_empty() { clean(&body) } else { String::new() };
    Some(Page {
        port: 0,
        title,
        server,
        realm,
        text,
        model_api: None,
    })
}

/// Logiciel qui sert des modèles à l'adresse standard `/v1/models`.
async fn model_api(client: &Client, base: &str, port: u16) -> Option<&'static str> {
    let response = client
        .get(format!("{base}v1/models"))
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?;
    model_server(&read_limited(response).await, port)
}

fn model_server(body: &str, port: u16) -> Option<&'static str> {
    let json: serde_json::Value = serde_json::from_str(body).ok()?;
    let models = json.get("data")?.as_array()?;
    let owner = models
        .first()
        .and_then(|m| m.get("owned_by")?.as_str())
        .unwrap_or_default();
    Some(match owner {
        "vllm" => "vLLM",
        "llamacpp" => "llama.cpp",
        _ if port == 1234 => "LM Studio",
        _ if json.get("object")?.as_str()? == "list" => "API compatible OpenAI",
        _ => return None,
    })
}

async fn ssh_banner(ip: Ipv4Addr) -> Option<String> {
    let read = async {
        let mut stream = TcpStream::connect((ip, 22)).await.ok()?;
        let mut buf = [0; 256];
        let n = stream.read(&mut buf).await.ok()?;
        let text = String::from_utf8_lossy(&buf[..n]);
        let line = text.lines().find(|l| l.starts_with("SSH-"))?;
        Some(clean(line))
    };
    timeout(Duration::from_secs(2), read).await.ok()?
}

async fn read_service(client: &Client, ip: Ipv4Addr, port: u16, web: Web) -> Option<Page> {
    let url = page_url(ip, port, web);
    let mut page = fetch_page(client, url.clone()).await?;
    page.port = port;
    if MODEL_API_PORTS.contains(&port) {
        page.model_api = model_api(client, &url, port).await;
    }
    Some(page)
}

/// Ports où une requête HTTP pourrait déclencher une impression.
fn may_print(port: u16) -> bool {
    port == 515 || (9100..=9109).contains(&port)
}

/// Relève la bannière SSH et les pages d'accueil des ports ouverts. `explore` interroge aussi en
/// HTTP(S) les ports absents du catalogue, où se cachent les services déplacés.
pub async fn collect(ip: Ipv4Addr, ports: &[u16], client: &Client, explore: bool) -> (Option<String>, Vec<Page>) {
    let known = services::all()
        .filter(|s| s.web != Web::No && ports.contains(&s.port))
        .map(|s| (s.port, s.web, false));
    let others = ports
        .iter()
        .filter(|port| explore && !may_print(**port) && services::name(**port).is_empty())
        .take(48)
        .map(|port| (*port, Web::Http, true));
    // Rassemblées d'avance : une itération paresseuse rendrait ce futur non `Send`.
    let pages: Vec<_> = known
        .chain(others)
        .map(|(port, web, guess)| async move {
            match read_service(client, ip, port, web).await {
                Some(page) if !guess || !page.title.is_empty() || page_software(&page).is_some() => Some(page),
                _ if guess => read_service(client, ip, port, Web::Https).await,
                other => other,
            }
        })
        .collect();
    let banner = async {
        if ports.contains(&22) {
            ssh_banner(ip).await
        } else {
            None
        }
    };
    let (banner, pages): (_, Vec<_>) = tokio::join!(banner, stream::iter(pages).buffered(8).collect());
    (banner, pages.into_iter().flatten().collect())
}

/// Interroge les équipements UPnP du réseau local (box, téléviseurs, enceintes, NAS…).
/// Sans effet si le réseau scanné n'est pas directement connecté.
pub async fn upnp_devices(range: &IpRange) -> HashMap<Ipv4Addr, Upnp> {
    let Some(local) = net::local_address(range) else {
        return HashMap::new();
    };
    let locations = ssdp_search(local).await.unwrap_or_default();
    let Ok(client) = web_client() else {
        return HashMap::new();
    };
    let described = locations
        .into_iter()
        .filter(|(ip, _)| range.contains(*ip))
        .map(|(ip, url)| {
            let client = &client;
            async move { Some((ip, describe(client, url).await?)) }
        });
    join_all(described).await.into_iter().flatten().collect()
}

async fn ssdp_search(local: Ipv4Addr) -> Result<HashMap<Ipv4Addr, Url>> {
    const QUERY: &str = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n\
                         MX: 1\r\nST: upnp:rootdevice\r\n\r\n";
    let socket = net::udp_socket(Some(local))?;
    // Deux envois : UDP ne garantit pas la livraison.
    for _ in 0..2 {
        socket
            .send_to(QUERY.as_bytes(), (Ipv4Addr::new(239, 255, 255, 250), 1900))
            .await?;
    }
    let mut found = HashMap::new();
    let mut buf = [0; 2048];
    let end = Instant::now() + Duration::from_millis(2500);
    while let Some(left) = end.checked_duration_since(Instant::now()) {
        let Ok(received) = timeout(left, socket.recv_from(&mut buf)).await else {
            break;
        };
        // Sous Windows, une erreur de réception peut venir d'un envoi antérieur refusé.
        let Ok((n, from)) = received else { continue };
        if let IpAddr::V4(ip) = from.ip()
            && let Some(url) = location(&String::from_utf8_lossy(&buf[..n]), ip)
            && found.len() < 256
        {
            found.entry(ip).or_insert(url);
        }
    }
    Ok(found)
}

/// Adresse de la description, seulement si elle se trouve sur l'équipement qui répond.
fn location(reply: &str, from: Ipv4Addr) -> Option<Url> {
    let line = reply
        .lines()
        .find(|l| l.get(..9).is_some_and(|h| h.eq_ignore_ascii_case("location:")))?;
    let url: Url = line[9..].trim().parse().ok()?;
    (url.scheme() == "http" && url.host_str() == Some(&from.to_string())).then_some(url)
}

async fn describe(client: &Client, url: Url) -> Option<Upnp> {
    let xml = read_limited(client.get(url).send().await.ok()?.error_for_status().ok()?).await;
    Some(parse_description(&xml))
}

fn parse_description(xml: &str) -> Upnp {
    Upnp {
        friendly_name: tag(xml, "friendlyName"),
        manufacturer: tag(xml, "manufacturer"),
        model: tag(xml, "modelName"),
        gateway: tag(xml, "deviceType").contains("InternetGatewayDevice"),
        media: ["MediaRenderer", "ZonePlayer", ":dial:", ":tvdevice:"]
            .iter()
            .any(|kind| tag(xml, "deviceType").contains(kind)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(title: &str, server: &str) -> Vec<Page> {
        vec![Page {
            title: title.into(),
            server: server.into(),
            ..Default::default()
        }]
    }

    fn model(e: Evidence<'_>) -> Option<String> {
        identify(&e).map(|i| i.model)
    }

    #[test]
    fn recognises_common_devices() {
        let title = "pve1 - Proxmox Virtual Environment";
        assert_eq!(
            model(Evidence {
                pages: page(title, "pve-api-daemon/3.0"),
                ..Default::default()
            })
            .unwrap(),
            "Proxmox VE"
        );
        let pi = Some("Raspberry Pi Trading Ltd");
        assert_eq!(
            model(Evidence {
                vendor: pi,
                ..Default::default()
            })
            .unwrap(),
            "Raspberry Pi"
        );
        let debian = Some("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3".to_owned());
        assert_eq!(
            model(Evidence {
                vendor: pi,
                ssh_banner: debian.clone(),
                ..Default::default()
            })
            .unwrap(),
            "Raspberry Pi"
        );
        assert_eq!(
            model(Evidence {
                ssh_banner: debian,
                ..Default::default()
            })
            .unwrap(),
            "Linux (Debian)"
        );
        assert_eq!(
            model(Evidence {
                vendor: pi,
                pages: page("Home Assistant", ""),
                ..Default::default()
            })
            .unwrap(),
            "Home Assistant · Raspberry Pi"
        );
        assert_eq!(
            model(Evidence {
                vendor: Some("Proxmox Server Solutions GmbH"),
                ..Default::default()
            })
            .unwrap(),
            "Machine virtuelle Proxmox"
        );
    }

    #[test]
    fn recognises_the_internet_box() {
        let livebox = Evidence {
            gateway: true,
            pages: page("Livebox", ""),
            ..Default::default()
        };
        assert_eq!(model(livebox).unwrap(), "Box internet (Livebox)");
        let silent = Evidence {
            gateway: true,
            vendor: Some("Sagemcom Broadband SAS"),
            ..Default::default()
        };
        assert_eq!(model(silent).unwrap(), "Box ou routeur (Sagemcom Broadband SAS)");
        let pfsense = Evidence {
            gateway: true,
            pages: page("pfSense - Login", "nginx"),
            ..Default::default()
        };
        assert_eq!(model(pfsense).unwrap(), "Pare-feu pfSense · passerelle");
    }

    #[test]
    fn marks_weak_clues_as_probable() {
        assert_eq!(identify(&Evidence::default()), None);
        let vague = Evidence {
            ports: &[80, 443, 8006],
            pages: page("Login", "nginx"),
            ..Default::default()
        };
        assert_eq!(model(vague).unwrap(), "Ordinateur ou serveur (probable)");
        let phone = Evidence {
            mac: Some("da:00:00:00:00:01".parse().unwrap()),
            ttl: Some(64),
            ..Default::default()
        };
        assert_eq!(model(phone.clone()).unwrap(), "Smartphone ou tablette (probable)");
        let windows = Evidence {
            ttl: Some(127),
            ..phone.clone()
        };
        assert_eq!(model(windows).unwrap(), "PC Windows (probable)");
        // Une carte sans adresse MAC d'usine, mais avec SSH, n'est pas un téléphone.
        let board = Evidence { ports: &[22], ..phone };
        assert_eq!(model(board).unwrap(), "Ordinateur ou serveur (probable)");
        let dell = Evidence {
            vendor: Some("Dell Inc."),
            ..Default::default()
        };
        assert_eq!(model(dell).unwrap(), "PC Dell (probable)");
    }

    fn announce(kind: &str, label: &str, txt: &[&str]) -> Evidence<'static> {
        let service = Service {
            kind: kind.into(),
            label: label.into(),
            txt: txt.iter().map(|t| (*t).to_owned()).collect(),
        };
        Evidence {
            mdns: Announce {
                hostname: None,
                services: vec![service],
            },
            ..Default::default()
        }
    }

    #[test]
    fn recognises_phones_and_tablets() {
        // Mêmes annonces que de vrais appareils Android, avec des identifiants fictifs.
        let tablet = announce(
            "_fc9f5ed42c8a._tcp",
            "IAAAAAAAAAAAAA",
            &["f=5260", "n=NAAAAAAAAAAAAAAAAAAAAAA"],
        );
        assert_eq!(model(tablet).unwrap(), "Tablette Android");
        let android = announce("_nearbypresence._tcp", "nearby-presence-nsd-x", &[]);
        assert_eq!(model(android).unwrap(), "Android (smartphone ou tablette)");
        let named = Evidence {
            hostname: Some("Android_AB12CD34"),
            ..Default::default()
        };
        assert_eq!(model(named).unwrap(), "Android (smartphone ou tablette)");

        // Le nom donné par la box précise l'annonce, sans jamais la rendre plus vague.
        let quick = |host| Evidence {
            hostname: Some(host),
            ..announce("_fc9f5ed42c8a._tcp", "x", &["n=NAAAAAAAAAAAAAAAAAAAAAA"])
        };
        assert_eq!(model(quick("pixel-11-pro")).unwrap(), "Google Pixel 11 Pro");
        assert_eq!(model(quick("android9")).unwrap(), "Tablette Android");

        let iphone = announce("_companion-link._tcp", "iPhone de Léa", &["rpMd=iPhone15,2"]);
        assert_eq!(model(iphone).unwrap(), "iPhone 14 Pro");
        let ipad = announce("_companion-link._tcp", "iPad du salon", &[]);
        assert_eq!(model(ipad).unwrap(), "iPad");
        let unnamed = announce("_companion-link._tcp", "Zoé", &[]);
        assert_eq!(model(unnamed).unwrap(), "Appareil Apple");
    }

    #[test]
    fn an_iphone_known_by_its_port_is_a_mobile() {
        let phone = Evidence {
            ports: &[62078],
            ..Default::default()
        };
        assert_eq!(identify(&phone).unwrap().kind, Mobile);
    }

    #[test]
    fn recognises_windows_but_not_its_imitators() {
        // Pare-feu de Windows : ping sans réponse, un seul port ouvert.
        let firewalled = |ttl| Evidence {
            vendor: Some("Intel Corporate"),
            ports: &[7680],
            ttl,
            ..Default::default()
        };
        assert_eq!(model(firewalled(None)).unwrap(), "PC Windows");
        assert_ne!(model(firewalled(Some(64))).unwrap(), "PC Windows");

        let netbios = |mac: Option<&str>| {
            Some(NetBios {
                name: "PC-SALON".into(),
                workgroup: None,
                mac: mac.map(|m| m.parse().unwrap()),
            })
        };
        let pc = Evidence {
            netbios: netbios(Some("00:1b:2c:03:04:05")),
            ..Default::default()
        };
        assert_eq!(model(pc).unwrap(), "PC Windows");
        let smb = Some(Smb {
            name: "PC-SALON".into(),
            domain: String::new(),
            build: 26100,
        });
        assert_eq!(
            model(Evidence {
                smb,
                ..Default::default()
            })
            .unwrap(),
            "PC Windows 11"
        );

        let wsd = Some(Wsd {
            computer: true,
            ..Default::default()
        });
        let nas = Evidence {
            wsd: wsd.clone(),
            netbios: netbios(None),
            ttl: Some(64),
            hostname: Some("truenas"),
            ports: &[80, 5357],
            ..Default::default()
        };
        assert_eq!(model(nas).unwrap(), "TrueNAS");
        assert_eq!(
            model(Evidence {
                wsd,
                ttl: Some(128),
                ..Default::default()
            })
            .unwrap(),
            "PC Windows"
        );
        // TrueNAS se déclare « MacPro » pour l'icône du Finder.
        let mac = announce("_device-info._tcp", "nas", &["model=MacPro7,1@ECOLOR=226,226,224"]);
        assert_eq!(model(mac), None);
    }

    #[test]
    fn recognises_other_announced_devices() {
        let cast = announce("_googlecast._tcp", "x", &["md=Chromecast Audio", "fn=Salon"]);
        assert_eq!(model(cast).unwrap(), "Chromecast Audio");
        let tv = announce("_airplay._tcp", "Salon", &["manufacturer=LG", "model=OLED55C1"]);
        assert_eq!(model(tv).unwrap(), "LG OLED55C1");
        let plug = announce("_hap._tcp", "Prise", &["md=Eve Energy", "ci=7"]);
        assert_eq!(model(plug).unwrap(), "Eve Energy (prise)");
        let this = Evidence {
            this_machine: true,
            ..Default::default()
        };
        assert!(identify(&this).unwrap().clue.starts_with("cet ordinateur"));
    }

    #[test]
    fn reads_upnp_descriptions() {
        let xml = "<root><device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>\
                   <friendlyName>Ma box</friendlyName><manufacturer>ACME &amp; Co</manufacturer>\
                   <modelName>X\u{1b}[31m1</modelName></device></root>";
        let upnp = parse_description(xml);
        assert!(upnp.gateway);
        assert_eq!(upnp.manufacturer, "ACME & Co");
        assert!(!upnp.model.contains('\u{1b}'));
        assert_eq!(
            model(Evidence {
                upnp: Some(upnp),
                ..Default::default()
            })
            .unwrap(),
            "Box internet (ACME & Co X [31m1)"
        );
    }

    #[test]
    fn recognises_homelab_and_ai_services() {
        let ollama = Page {
            text: "Ollama is running".into(),
            ..Default::default()
        };
        let mut pages = page("Open WebUI", "uvicorn");
        pages.push(ollama);
        let banner = Some("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13".to_owned());
        let e = Evidence {
            ports: &[22, 3000, 9100, 11434],
            ssh_banner: banner.clone(),
            pages,
            ..Default::default()
        };
        assert_eq!(software(&e.pages), [("Open WebUI", true), ("Ollama", true)]);
        let found = identify(&e).unwrap();
        assert_eq!((found.model.as_str(), found.kind), ("Serveur IA", Computer));

        let e = Evidence {
            ports: &[22, 9100],
            ssh_banner: banner,
            pages: page("Jellyfin", ""),
            ..Default::default()
        };
        assert_eq!(identify(&e).unwrap().model, "Serveur homelab");
        // Un rôle précis reste prioritaire sur les services hébergés.
        let nas = Evidence {
            vendor: Some("Synology Incorporated"),
            pages: page("Jellyfin", ""),
            ..Default::default()
        };
        assert_eq!(identify(&nas).unwrap().model, "NAS Synology");
    }

    #[test]
    fn recognises_boards_by_hostname() {
        let banner = Some("SSH-2.0-OpenSSH_10.0p2 Debian-7".to_owned());
        let radxa = Evidence {
            hostname: Some("rock-5b"),
            ssh_banner: banner,
            ports: &[22],
            ..Default::default()
        };
        assert_eq!(model(radxa).unwrap(), "Radxa ROCK 5B");
        // Une adresse MAC aléatoire ne fait pas d'une carte un téléphone.
        let silent = Evidence {
            hostname: Some("rock-5c1"),
            mac: "b2:00:00:00:00:01".parse().ok(),
            ..Default::default()
        };
        let found = identify(&silent).unwrap();
        assert_eq!((found.model.as_str(), found.kind), ("Radxa ROCK 5C", Computer));
        assert_eq!(rock_model("rock-pi-4b").as_deref(), Some("Radxa ROCK Pi 4B"));
        assert_eq!(rock_model("rock-5-itx"), None);
        let pages = page("radxa-zero3 - Proxmox Virtual Environment", "");
        assert_eq!(
            model(Evidence {
                pages,
                ..Default::default()
            })
            .unwrap(),
            "Proxmox VE · Radxa"
        );
        assert_eq!(
            identify(&Evidence {
                hostname: Some("rocky"),
                ..Default::default()
            }),
            None
        );
    }

    #[test]
    fn lists_every_service_of_a_device() {
        let on = |port: u16, title: &str| Page {
            port,
            title: title.into(),
            ..Default::default()
        };
        let blocked = Page {
            port: 3100,
            text: "This hostname is not allowed for this Paperclip instance.".into(),
            ..Default::default()
        };
        let pages = [on(80, "Mon site"), on(3000, "Grafana"), blocked];
        let found = endpoints(&[22, 80, 3000, 3100, 54321], &pages);
        let names: Vec<_> = found.iter().map(|e| (e.port, e.name.as_str(), e.recognized)).collect();
        assert_eq!(
            names,
            [
                (22, "SSH", false),
                (80, "« Mon site »", false),
                (3000, "Grafana", true),
                (3100, "Paperclip", true),
                (54321, "", false)
            ]
        );
    }

    #[test]
    fn never_sends_http_to_printers() {
        assert!(may_print(9100) && may_print(515) && !may_print(3100));
    }

    #[test]
    fn recognises_model_apis() {
        let list = |owner: &str| format!(r#"{{"object":"list","data":[{{"id":"m","owned_by":"{owner}"}}]}}"#);
        assert_eq!(model_server(&list("vllm"), 8000), Some("vLLM"));
        assert_eq!(model_server(&list("llamacpp"), 8080), Some("llama.cpp"));
        assert_eq!(model_server(&list("organization_owner"), 1234), Some("LM Studio"));
        assert_eq!(model_server(&list("x"), 8000), Some("API compatible OpenAI"));
        assert_eq!(model_server("<html>", 8000), None);
    }

    #[test]
    fn suggests_the_open_web_port() {
        let ip = Ipv4Addr::new(10, 0, 0, 1);
        assert_eq!(web_url(ip, &[22, 443]), "https://10.0.0.1/");
        assert_eq!(web_url(ip, &[22, 8006]), "https://10.0.0.1:8006/");
        assert_eq!(web_url(ip, &[5000, 8080]), "http://10.0.0.1:8080/");
        assert_eq!(web_url(ip, &[]), "http://10.0.0.1/");
    }

    #[test]
    fn extracts_tags() {
        assert_eq!(
            tag("<HTML><titlebar>x</titlebar><Title lang=fr>\n É Box </TITLE>", "title"),
            "É Box"
        );
        assert_eq!(tag("<title>jamais fermé", "title"), "");
    }

    #[test]
    fn ignores_upnp_locations_on_another_host() {
        let from = Ipv4Addr::new(192, 168, 1, 1);
        let reply = |host: &str| format!("HTTP/1.1 200 OK\r\nLOCATION: http://{host}:5000/d.xml\r\n\r\n");
        assert!(location(&reply("192.168.1.1"), from).is_some());
        assert!(location(&reply("192.168.1.2"), from).is_none());
    }
}
