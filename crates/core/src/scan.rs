//! Découverte sans privilèges : connexions TCP, puis table ARP du système.
//!
//! Tenter une connexion oblige le système à résoudre l'adresse MAC ; un équipement du réseau
//! local qui filtre tous ses ports apparaît donc quand même dans la table ARP.

use std::{
    collections::BTreeMap,
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Result, bail};
use futures::{StreamExt, stream};
use ipnet::Ipv4Net;
use tokio::{net::TcpStream, sync::mpsc::UnboundedSender, time::timeout};

use crate::{
    device::{Device, DeviceKind},
    identify::{self, Evidence},
    net,
};

pub const DEFAULT_PORTS: &[u16] = &[
    21, 22, 23, 53, 80, 139, 443, 445, 515, 548, 554, 631, 1400, 1883, 3389, 5000, 5001, 5900, 8006, 8007, 8008, 8009,
    8080, 8123, 8291, 8443, 8728, 9100, 32400, 62078,
];
const DISCOVERY_PORTS: &[u16] = &[22, 80, 443, 445];
/// macOS limite par défaut un processus à 256 fichiers ouverts, sockets comprises.
const CONCURRENCY: usize = 128;
const MAX_HOSTS: usize = 4096;

#[derive(Clone, Debug)]
pub struct ScanOptions {
    pub network: Ipv4Net,
    pub ports: Vec<u16>,
    pub timeout: Duration,
    /// Les plages publiques sont refusées sans cet accord explicite.
    pub allow_public: bool,
}

impl ScanOptions {
    pub fn new(network: Ipv4Net) -> Self {
        Self {
            network,
            ports: DEFAULT_PORTS.to_vec(),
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
    match timeout(limit, TcpStream::connect((ip, port))).await {
        Ok(Ok(_)) => Probe::Open,
        Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => Probe::Refused,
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
    let network = options.network;
    if !options.allow_public && !net::is_private(network) {
        bail!("{network} n'est pas un réseau privé ; scan refusé sans autorisation explicite");
    }
    // Le compte vient du préfixe : ne jamais énumérer un /0 pour découvrir qu'il est trop grand.
    if network.prefix_len() < 20 {
        bail!("{network} est trop grand (maximum {MAX_HOSTS} adresses, soit un /20)");
    }
    let hosts: Vec<Ipv4Addr> = network.hosts().collect();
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
    let arp = net::arp_table().await;
    let mut alive: BTreeMap<Ipv4Addr, Vec<u16>> = found
        .into_iter()
        .filter(|(.., result)| *result != Probe::Silent)
        .map(|(ip, ..)| (ip, Vec::new()))
        .collect();
    for ip in hosts.iter().filter(|ip| arp.contains_key(ip)) {
        alive.entry(*ip).or_default();
    }

    let ips: Vec<_> = alive.keys().copied().collect();
    let (probes, upnp) = tokio::join!(
        probe_all(pairs(&ips, &options.ports), options.timeout, "Ports", progress.as_ref()),
        identify::upnp_devices(network),
    );
    for (ip, port, result) in probes {
        if result == Probe::Open {
            alive.entry(ip).or_default().push(port);
        }
    }

    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let gateway = net::default_gateway().await;
    let web = identify::web_client()?;
    let total = alive.len();
    let mut devices = stream::iter(alive)
        .map(|(ip, mut ports)| {
            let (mac, upnp, web) = (arp.get(&ip).copied(), upnp.get(&ip).cloned(), &web);
            async move {
                ports.sort_unstable();
                ports.dedup();
                let vendor = mac.and_then(|m| m.vendor()).map(str::to_owned);
                let (hostname, (ssh_banner, pages)) = tokio::join!(reverse_dns(ip), identify::collect(ip, &ports, web));
                let evidence = Evidence {
                    gateway: gateway == Some(ip),
                    mac,
                    vendor: vendor.as_deref(),
                    hostname: hostname.as_deref(),
                    ports: &ports,
                    ssh_banner,
                    pages,
                    upnp,
                };
                let found = identify::identify(&evidence);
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
                    ports,
                    last_seen: now,
                }
            }
        })
        // Chaque équipement peut ouvrir plusieurs connexions ; voir CONCURRENCY.
        .buffer_unordered(12);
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

/// Teste les 65 535 ports TCP d'un équipement. Quelques secondes s'il refuse les connexions,
/// environ quatre minutes s'il les ignore en silence.
pub async fn scan_ports(
    ip: Ipv4Addr,
    allow_public: bool,
    progress: Option<UnboundedSender<Progress>>,
) -> Result<Vec<u16>> {
    if !allow_public && !net::is_private(ip.into()) {
        bail!("{ip} n'est pas une adresse privée ; scan refusé sans autorisation explicite");
    }
    // Les ports courants d'abord, pour obtenir vite l'essentiel.
    let rest = (1..=u16::MAX).filter(|port| !DEFAULT_PORTS.contains(port));
    let ports = DEFAULT_PORTS.iter().copied().chain(rest);
    Ok(open_ports(ip, ports, progress.as_ref()).await)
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

/// Service habituel d'un port ; rien ne garantit que ce soit lui qui réponde.
pub fn service_name(port: u16) -> &'static str {
    match port {
        21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 | 465 | 587 => "SMTP",
        53 => "DNS",
        80 | 8080 => "HTTP",
        110 | 995 => "POP3",
        111 => "RPC",
        135 => "RPC Windows",
        139 | 445 => "Partage de fichiers (SMB)",
        143 | 993 => "IMAP",
        389 | 636 => "LDAP",
        443 | 8443 => "HTTPS",
        515 | 631 | 9100 => "Impression",
        548 => "Partage Apple (AFP)",
        554 => "Vidéo (RTSP)",
        1883 | 8883 => "MQTT",
        2049 => "NFS",
        2375 | 2376 => "Docker",
        3128 => "Proxy",
        3306 => "MySQL",
        3389 => "Bureau à distance (RDP)",
        5432 => "PostgreSQL",
        5900 => "VNC",
        5985 | 5986 => "WinRM",
        6379 => "Redis",
        8006 => "Proxmox VE",
        8007 => "Proxmox Backup Server",
        8009 => "Google Cast",
        8123 => "Home Assistant",
        8291 => "MikroTik WinBox",
        8728 | 8729 => "API MikroTik",
        27017 => "MongoDB",
        32400 => "Plex",
        62078 => "Synchronisation Apple",
        _ => "",
    }
}

async fn reverse_dns(ip: Ipv4Addr) -> Option<String> {
    let lookup = tokio::task::spawn_blocking(move || dns_lookup::lookup_addr(&IpAddr::V4(ip)));
    let name = timeout(Duration::from_secs(2), lookup).await.ok()?.ok()?.ok()?;
    (name.parse::<IpAddr>().is_err()).then(|| name.trim_end_matches('.').to_owned())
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
                .contains(&port)
        );
        assert!(scan_ports(Ipv4Addr::new(8, 8, 8, 8), false, None).await.is_err());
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
