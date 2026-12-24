//! Reconnaissance du modèle ou du rôle d'un équipement.
//!
//! On ne lit que ce que l'équipement publie sans authentification : bannière SSH, page
//! d'accueil web, description UPnP. Aucun identifiant n'est essayé. Sans indice net, le
//! résultat est `None` : mieux vaut « inconnu » qu'une étiquette fausse.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
    time::{Duration, Instant},
};

use anyhow::Result;
use futures::{StreamExt, future::join_all, stream};
use reqwest::{Client, Url, redirect::Policy};
use tokio::{
    io::AsyncReadExt,
    net::{TcpStream, UdpSocket},
    time::timeout,
};

use crate::{
    device::{DeviceKind, Endpoint, Mac},
    net::{self, IpRange},
    services::{self, SERVICES, SOFTWARE, Web},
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
    /// Modèle annoncé par mDNS.
    pub mdns_model: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Identity {
    pub model: String,
    pub kind: DeviceKind,
    pub clue: String,
}

use DeviceKind::{Computer, Iot, Network, Printer};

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
    ("sonos", "Sonos", Iot),
    ("chromecast", "Chromecast", Iot),
    ("roku", "Roku", Iot),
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
    ("sonos", "Sonos", Iot),
    ("espressif", "Objet connecté (ESP)", Iot),
    ("signify", "Éclairage Philips Hue", Iot),
    ("philips lighting", "Éclairage Philips Hue", Iot),
    ("nintendo", "Console Nintendo", Iot),
    ("sony interactive", "PlayStation", Iot),
];

/// Logiciel reconnu sur une page, et s'il s'agit d'un outil IA.
fn page_software(page: &Page) -> Option<(&'static str, bool)> {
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
fn board(e: &Evidence<'_>) -> Option<(&'static str, String)> {
    let vendor = e.vendor.unwrap_or_default().to_lowercase();
    for (word, name) in [("raspberry pi", "Raspberry Pi"), ("xunlong", "Orange Pi")] {
        if vendor.contains(word) {
            return Some((name, "fabricant de la carte réseau".into()));
        }
    }
    let node = e
        .pages
        .iter()
        .find_map(|p| p.title.strip_suffix(" - Proxmox Virtual Environment"));
    e.hostname.into_iter().chain(node).find_map(|host| {
        let lower = host.to_lowercase();
        let (_, name) = BOARDS.iter().find(|(prefix, _)| lower.starts_with(prefix))?;
        Some((*name, format!("nom d'hôte : {host}")))
    })
}

pub fn identify(e: &Evidence<'_>) -> Option<Identity> {
    let mut found = role(e);
    // Des services reconnus décrivent mieux une machine que « Linux » ou « PC ».
    let services = software(&e.pages);
    let generic = found
        .as_ref()
        .is_none_or(|f| f.model.starts_with("Linux") || f.model == "FreeBSD");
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
            Some(f) if f.model.starts_with("Linux") || f.model.starts_with(board) => {
                f.model = board.into();
                f.clue = clue;
            }
            Some(f) => {
                f.model = format!("{} · {board}", f.model);
                f.clue = format!("{} ; {clue}", f.clue);
            }
            None => found = Some(identity(board, Computer, &clue)),
        }
    }
    if e.gateway {
        match &mut found {
            Some(f) if f.model.starts_with("Box internet") => {}
            Some(f) if f.kind == Network => f.model += " · passerelle",
            Some(f) => {
                f.model += " · passerelle";
                f.kind = Network;
            }
            None => {
                // Le fabricant aide à reconnaître la box quand elle ne dit rien d'elle-même.
                let model = match e.vendor {
                    Some(v) => format!("Box ou routeur ({})", clean(v)),
                    None => "Box ou routeur".into(),
                };
                found = Some(identity(&model, Network, "passerelle par défaut du réseau"));
            }
        }
    }
    found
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
                identity(&model, DeviceKind::guess(e.ports, e.vendor), &clue)
            });
        }
    }
    if let Some(model) = &e.mdns_model {
        let clue = format!("mDNS : « {model} »");
        let known = search(PRODUCTS, model, &clue);
        return known.or_else(|| Some(identity(model, DeviceKind::guess(e.ports, e.vendor), &clue)));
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
        return Some(identity(
            "iPhone ou iPad",
            Computer,
            "port 62078 (synchronisation Apple)",
        ));
    }
    if has(8009) && has(8008) {
        return Some(identity("Appareil Google Cast", Iot, "ports 8008 et 8009"));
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
    None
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

async fn read_limited(mut response: reqwest::Response) -> String {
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
    let local = net::interfaces()
        .unwrap_or_default()
        .into_iter()
        .find(|i| range.overlaps(i.net));
    let Some(local) = local else { return HashMap::new() };
    let locations = ssdp_search(local.net.addr()).await.unwrap_or_default();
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
    let socket = UdpSocket::bind((local, 0)).await?;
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
        let (n, from) = received?;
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
    fn stays_silent_without_a_clear_clue() {
        assert_eq!(identify(&Evidence::default()), None);
        let vague = Evidence {
            ports: &[80, 443, 8006],
            pages: page("Login", "nginx"),
            ..Default::default()
        };
        assert_eq!(identify(&vague), None);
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
        assert_eq!(model(radxa).unwrap(), "Radxa");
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
