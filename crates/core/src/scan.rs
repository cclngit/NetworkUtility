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
use tokio::{net::TcpStream, sync::mpsc::UnboundedSender, time::timeout};

use crate::{
    device::{Device, DeviceKind, Endpoint},
    identify::{self, Evidence},
    mdns,
    net::{self, IpRange},
    services,
};

const DISCOVERY_PORTS: &[u16] = &[22, 80, 443, 445];
/// macOS limite par défaut un processus à 256 fichiers ouverts, sockets comprises.
const CONCURRENCY: usize = 128;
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
    let (probes, upnp, mdns) = tokio::join!(
        probe_all(pairs(&ips, &options.ports), options.timeout, "Ports", progress.as_ref()),
        identify::upnp_devices(&range),
        mdns::lookup(&range, &ips),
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
            let announce = mdns.get(&ip).cloned().unwrap_or_default();
            async move {
                ports.sort_unstable();
                ports.dedup();
                let vendor = mac.and_then(|m| m.vendor()).map(str::to_owned);
                let (hostname, (ssh_banner, pages)) =
                    tokio::join!(reverse_dns(ip), identify::collect(ip, &ports, web, false));
                let hostname = hostname.or(announce.hostname);
                let evidence = Evidence {
                    gateway: gateway == Some(ip),
                    mac,
                    vendor: vendor.as_deref(),
                    hostname: hostname.as_deref(),
                    ports: &ports,
                    ssh_banner,
                    pages,
                    upnp,
                    mdns_model: announce.model,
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
                .iter()
                .any(|e| e.port == port)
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
