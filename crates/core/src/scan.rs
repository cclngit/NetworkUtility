//! Découverte sans privilèges : connexions TCP, puis table ARP du système.
//!
//! Tenter une connexion oblige le système à résoudre l'adresse MAC ; un équipement du réseau
//! local qui filtre tous ses ports apparaît donc quand même dans la table ARP.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Result, bail};
use futures::{StreamExt, stream};
use tokio::{sync::mpsc::UnboundedSender, time::timeout};

use crate::{
    device::{Device, DeviceKind, Endpoint, Mac},
    dns, hints,
    identify::{self, Evidence},
    mdns,
    net::{self, IpRange},
    services, windows,
};

const DISCOVERY_PORTS: &[u16] = &[22, 80, 443, 445];
/// macOS limite par défaut un processus à 256 fichiers ouverts, sockets comprises.
const CONCURRENCY: usize = 128;
/// Pings simultanés ; chacun est un processus du système.
const PINGS: usize = 48;
const MAX_HOSTS: u64 = 4096;

#[derive(Clone, Debug)]
pub struct ScanOptions {
    pub range: IpRange,
    pub ports: Vec<u16>,
    pub timeout: Duration,
    /// Les plages publiques sont refusées sans cet accord explicite.
    pub allow_public: bool,
}

impl ScanOptions {
    pub fn new(range: IpRange) -> Self {
        Self {
            range,
            ports: services::default_ports(),
            timeout: Duration::from_millis(500),
            allow_public: false,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Progress {
    pub phase: &'static str,
    pub done: usize,
    pub total: usize,
}

#[derive(Clone, Copy, PartialEq)]
enum Probe {
    Open,
    /// Port fermé, mais l'hôte a répondu.
    Refused,
    Silent,
}

async fn probe(ip: Ipv4Addr, port: u16, limit: Duration) -> Probe {
    match net::connect(ip, port, limit).await {
        Ok(_) => Probe::Open,
        Err(e) if e.kind() == ErrorKind::ConnectionRefused => Probe::Refused,
        _ => Probe::Silent,
    }
}

async fn probe_all(
    targets: Vec<(Ipv4Addr, u16)>,
    limit: Duration,
    phase: &'static str,
    progress: Option<&UnboundedSender<Progress>>,
) -> Vec<(Ipv4Addr, u16, Probe)> {
    let total = targets.len();
    let mut results = stream::iter(targets)
        .map(|(ip, port)| async move { (ip, port, probe(ip, port, limit).await) })
        .buffer_unordered(CONCURRENCY);
    let mut out = Vec::with_capacity(total);
    while let Some(result) = results.next().await {
        out.push(result);
        if let Some(tx) = progress
            && (out.len() % 32 == 0 || out.len() == total)
        {
            tx.send(Progress {
                phase,
                done: out.len(),
                total,
            })
            .ok();
        }
    }
    out
}

pub async fn scan(options: ScanOptions, progress: Option<UnboundedSender<Progress>>) -> Result<Vec<Device>> {
    let range = options.range;
    if !options.allow_public && !range.is_private() {
        bail!("{range} n'est pas un réseau privé ; scan refusé sans autorisation explicite");
    }
    if range.count() > MAX_HOSTS {
        bail!("{range} est trop grand (maximum {MAX_HOSTS} adresses)");
    }
    let hosts: Vec<Ipv4Addr> = range.addresses().collect();
    let pairs = |ips: &[Ipv4Addr], ports: &[u16]| -> Vec<_> {
        // Par port puis par hôte, pour ne pas concentrer les connexions sur un équipement.
        ports
            .iter()
            .flat_map(|&port| ips.iter().map(move |&ip| (ip, port)))
            .collect()
    };

    let found = probe_all(
        pairs(&hosts, DISCOVERY_PORTS),
        options.timeout,
        "Découverte",
        progress.as_ref(),
    )
    .await;
    // Le ping réveille les téléphones en veille et trouve, derrière un routeur, les machines qui
    // filtrent tous leurs ports. Son TTL distingue Windows des autres systèmes.
    let ttl = ping_all(&hosts, progress.as_ref()).await;
    let mut arp = net::arp_table().await;
    arp.extend(net::own_macs().await);
    let mut alive: BTreeMap<Ipv4Addr, Vec<u16>> = found
        .into_iter()
        .filter(|(.., result)| *result != Probe::Silent)
        .map(|(ip, ..)| (ip, Vec::new()))
        .collect();
    for ip in hosts.iter().filter(|ip| ttl.contains_key(ip)) {
        alive.entry(*ip).or_default();
    }
    for ip in silent(&hosts, &arp, &alive) {
        alive.entry(ip).or_default();
    }

    let ips: Vec<_> = alive.keys().copied().collect();
    let web = identify::web_client()?;
    let (probes, upnp, mdns, netbios, wsd) = tokio::join!(
        probe_all(pairs(&ips, &options.ports), options.timeout, "Ports", progress.as_ref()),
        identify::upnp_devices(&range),
        mdns::lookup(&range, &ips),
        windows::netbios(&ips),
        windows::wsd(&range, &web),
    );
    for (ip, port, result) in probes {
        if result == Probe::Open {
            alive.entry(ip).or_default().push(port);
        }
    }

    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let gateway = net::default_gateway().await;
    // Le serveur qui distribue les adresses connaît le nom des appareils : souvent la passerelle,
    // sinon un autre serveur DNS du réseau scanné.
    let others = alive
        .iter()
        .filter(|(ip, ports)| ports.contains(&53) && gateway != Some(**ip));
    let servers: Vec<Ipv4Addr> = gateway.into_iter().chain(others.map(|(ip, _)| *ip)).take(4).collect();
    let lan_names = dns::reverse(&servers, &ips).await;
    let own: Vec<Ipv4Addr> = net::interfaces()?.iter().map(|i| i.net.addr()).collect();
    let total = alive.len();
    let mut devices = stream::iter(alive)
        .map(|(ip, mut ports)| {
            let (upnp, netbios, wsd, web) = (upnp.get(&ip), netbios.get(&ip), wsd.get(&ip), &web);
            // Derrière un routeur, seul NetBIOS donne encore l'adresse MAC.
            let mac = arp.get(&ip).copied().or(netbios.and_then(|n| n.mac));
            let lan_name = lan_names.get(&ip).cloned();
            let (ttl, this_machine) = (ttl.get(&ip).copied(), own.contains(&ip));
            let announce = mdns.get(&ip).cloned().unwrap_or_default();
            async move {
                ports.sort_unstable();
                ports.dedup();
                let vendor = mac.and_then(|m| m.vendor()).map(str::to_owned);
                let smb = async {
                    if ports.contains(&445) {
                        windows::smb(ip).await
                    } else {
                        None
                    }
                };
                let (dns, (ssh_banner, pages), smb, media_model) = tokio::join!(
                    reverse_dns(ip),
                    identify::collect(ip, &ports, web, false),
                    smb,
                    identify::media_model(ip, &ports, web),
                );
                // Le nom choisi par l'appareil, sinon celui que le réseau lui connaît.
                let announced = announce.hostname.clone();
                let hostname = announced
                    .clone()
                    .filter(|name| !hints::is_random_name(name))
                    .or(dns)
                    .or(lan_name.filter(|name| !hints::is_random_name(name)))
                    .or_else(|| announce.services.iter().find_map(|s| s.get("fn")))
                    .or_else(|| netbios.map(|n| n.name.clone()))
                    .or_else(|| smb.as_ref().map(|s| s.name.clone()).filter(|n| !n.is_empty()))
                    .or_else(|| wsd.and_then(|w| w.name.clone()))
                    .or(announced);
                let evidence = Evidence {
                    gateway: gateway == Some(ip),
                    mac,
                    vendor: vendor.as_deref(),
                    hostname: hostname.as_deref(),
                    ports: &ports,
                    ssh_banner,
                    pages,
                    upnp: upnp.cloned(),
                    mdns: announce,
                    netbios: netbios.cloned(),
                    smb,
                    wsd: wsd.cloned(),
                    ttl,
                    media_model,
                    this_machine,
                };
                let found = identify::identify(&evidence);
                let endpoints = identify::endpoints(&ports, &evidence.pages);
                Device {
                    ip: Some(ip),
                    mac,
                    name: None,
                    kind: found
                        .as_ref()
                        .map_or_else(|| DeviceKind::guess(&ports, vendor.as_deref()), |f| f.kind),
                    clue: found.as_ref().map(|f| f.clue.clone()),
                    model: found.map(|f| f.model),
                    hostname,
                    vendor,
                    endpoints,
                    hardware: None,
                    ports,
                    last_seen: now,
                    offline: false,
                }
            }
        })
        // Chaque équipement peut ouvrir plusieurs connexions ; voir CONCURRENCY.
        .buffer_unordered(6);
    let mut out = Vec::with_capacity(total);
    while let Some(device) = devices.next().await {
        out.push(device);
        if let Some(tx) = &progress {
            tx.send(Progress {
                phase: "Identification",
                done: out.len(),
                total,
            })
            .ok();
        }
    }
    out.sort_by_key(|d| d.ip);
    Ok(out)
}

/// Équipements muets, connus seulement par la table ARP. Elle garde quelques minutes l'ancienne
/// adresse d'un équipement qui vient d'en changer : ignorer celle dont la MAC répond ailleurs.
fn silent(hosts: &[Ipv4Addr], arp: &HashMap<Ipv4Addr, Mac>, alive: &BTreeMap<Ipv4Addr, Vec<u16>>) -> Vec<Ipv4Addr> {
    let answering: HashSet<Mac> = alive.keys().filter_map(|ip| arp.get(ip).copied()).collect();
    let stale = |ip: &Ipv4Addr| arp.get(ip).is_none_or(|mac| answering.contains(mac));
    hosts
        .iter()
        .copied()
        .filter(|ip| !alive.contains_key(ip) && !stale(ip))
        .collect()
}

async fn ping_all(hosts: &[Ipv4Addr], progress: Option<&UnboundedSender<Progress>>) -> BTreeMap<Ipv4Addr, u8> {
    let mut results = stream::iter(hosts.to_vec())
        .map(|ip| async move { (ip, windows::ping(ip).await) })
        .buffer_unordered(PINGS);
    let (mut found, mut done) = (BTreeMap::new(), 0);
    while let Some((ip, ttl)) = results.next().await {
        done += 1;
        found.extend(ttl.map(|ttl| (ip, ttl)));
        if let Some(tx) = progress {
            tx.send(Progress {
                phase: "Ping",
                done,
                total: hosts.len(),
            })
            .ok();
        }
    }
    found
}

/// Teste les 65 535 ports TCP d'un équipement. Quelques secondes s'il refuse les connexions,
/// environ quatre minutes s'il les ignore en silence. Identifie ensuite ce qui répond.
pub async fn scan_ports(
    ip: Ipv4Addr,
    allow_public: bool,
    progress: Option<UnboundedSender<Progress>>,
) -> Result<Vec<Endpoint>> {
    if !allow_public && !IpRange::from(ip).is_private() {
        bail!("{ip} n'est pas une adresse privée ; scan refusé sans autorisation explicite");
    }
    // Les ports courants d'abord, pour obtenir vite l'essentiel.
    let common = services::default_ports();
    let rest = (1..=u16::MAX).filter(|port| !common.contains(port));
    let ports = common.iter().copied().chain(rest);
    let open = open_ports(ip, ports, progress.as_ref()).await;
    let (_, pages) = identify::collect(ip, &open, &identify::web_client()?, true).await;
    Ok(identify::endpoints(&open, &pages))
}

async fn open_ports(
    ip: Ipv4Addr,
    ports: impl Iterator<Item = u16>,
    progress: Option<&UnboundedSender<Progress>>,
) -> Vec<u16> {
    let targets = ports.map(|port| (ip, port)).collect();
    let results = probe_all(targets, Duration::from_millis(500), "Ports", progress).await;
    let mut open: Vec<u16> = results
        .into_iter()
        .filter(|r| r.2 == Probe::Open)
        .map(|r| r.1)
        .collect();
    open.sort_unstable();
    open
}

async fn reverse_dns(ip: Ipv4Addr) -> Option<String> {
    let lookup = tokio::task::spawn_blocking(move || dns_lookup::lookup_addr(&IpAddr::V4(ip)));
    let name = timeout(Duration::from_secs(2), lookup).await.ok()?.ok()?.ok()?;
    (name.parse::<IpAddr>().is_err()).then(|| dns::local_name(&name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn finds_an_open_port_on_localhost() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut options = ScanOptions::new("127.0.0.1/32".parse().unwrap());
        options.ports = vec![port];
        let devices = scan(options, None).await.unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].ports, [port]);
    }

    #[tokio::test]
    async fn port_scan_finds_unusual_ports() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(
            scan_ports(Ipv4Addr::LOCALHOST, false, None)
                .await
                .unwrap()
                .iter()
                .any(|e| e.port == port)
        );
        assert!(scan_ports(Ipv4Addr::new(8, 8, 8, 8), false, None).await.is_err());
    }

    #[test]
    fn ignores_the_former_address_of_a_device() {
        let ip = |last| Ipv4Addr::new(10, 0, 0, last);
        let (moved, asleep) = (Mac([0, 0, 0, 0, 0, 1]), Mac([0, 0, 0, 0, 0, 2]));
        let arp = HashMap::from([(ip(1), moved), (ip(2), moved), (ip(3), asleep)]);
        let alive = BTreeMap::from([(ip(2), vec![])]);
        assert_eq!(silent(&[ip(1), ip(2), ip(3), ip(4)], &arp, &alive), [ip(3)]);
    }

    #[tokio::test]
    async fn refuses_public_and_huge_ranges() {
        assert!(
            scan(ScanOptions::new("8.8.8.0/24".parse().unwrap()), None)
                .await
                .is_err()
        );
        assert!(
            scan(ScanOptions::new("10.0.0.0/8".parse().unwrap()), None)
                .await
                .is_err()
        );
    }
}
