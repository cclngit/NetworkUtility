use std::{collections::HashMap, net::Ipv4Addr};

use anyhow::{Result, bail};
use ipnet::Ipv4Net;
use tokio::process::Command;

use crate::device::Mac;

#[derive(Clone, Debug)]
pub struct Interface {
    pub name: String,
    pub net: Ipv4Net,
}

/// Interfaces IPv4 actives, hors boucle locale et liaisons point à point.
pub fn interfaces() -> Result<Vec<Interface>> {
    let mut list = Vec::new();
    for iface in if_addrs::get_if_addrs()? {
        if iface.is_loopback() {
            continue;
        }
        if let if_addrs::IfAddr::V4(v4) = &iface.addr
            && let Ok(net) = Ipv4Net::with_netmask(v4.ip, v4.netmask)
            && net.prefix_len() < 31
            && !v4.ip.is_link_local()
        {
            list.push(Interface {
                name: iface.name.clone(),
                net,
            });
        }
    }
    Ok(list)
}

/// Réseau proposé par défaut : celui qui porte la route par défaut, sinon la première interface.
pub fn default_network() -> Option<Ipv4Net> {
    let list = interfaces().ok()?;
    // `connect` en UDP n'émet aucun paquet : il fait seulement choisir une route au système.
    let local = std::net::UdpSocket::bind("0.0.0.0:0").ok().and_then(|s| {
        s.connect("192.0.2.1:9").ok()?;
        s.local_addr().ok()
    });
    let found = list
        .iter()
        .find(|i| Some(std::net::IpAddr::V4(i.net.addr())) == local.map(|a| a.ip()));
    found.or(list.first()).map(|i| i.net.trunc())
}

/// Passerelle par défaut : la box, sur un réseau domestique.
pub async fn default_gateway() -> Option<Ipv4Addr> {
    let gateway = tokio::task::spawn_blocking(netdev::get_default_gateway)
        .await
        .ok()?
        .ok()?;
    gateway.ipv4.first().copied()
}

/// Accepte `192.168.1.0/24` ou une adresse seule.
pub fn parse_network(text: &str) -> Result<Ipv4Net> {
    let text = text.trim();
    if let Ok(ip) = text.parse::<Ipv4Addr>() {
        return Ok(ip.into());
    }
    match text.parse::<Ipv4Net>() {
        Ok(net) => Ok(net.trunc()),
        Err(_) => bail!("réseau invalide : « {text} » (exemple : 192.168.1.0/24)"),
    }
}

/// Vrai si toute la plage est privée, locale ou CGNAT.
pub fn is_private(net: Ipv4Net) -> bool {
    [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "127.0.0.0/8",
        "100.64.0.0/10",
    ]
    .iter()
    .any(|range| range.parse::<Ipv4Net>().unwrap().contains(&net))
}

/// Table ARP du système. Vide si elle ne peut pas être lue.
pub async fn arp_table() -> HashMap<Ipv4Addr, Mac> {
    if cfg!(target_os = "linux") {
        return parse_arp(&std::fs::read_to_string("/proc/net/arp").unwrap_or_default());
    }
    let arg = if cfg!(windows) { "-a" } else { "-an" };
    match Command::new("arp").arg(arg).kill_on_drop(true).output().await {
        Ok(out) => parse_arp(&String::from_utf8_lossy(&out.stdout)),
        Err(_) => HashMap::new(),
    }
}

/// Une ligne utile contient une IPv4 et une MAC, quel que soit le système.
fn parse_arp(text: &str) -> HashMap<Ipv4Addr, Mac> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace().map(|w| w.trim_matches(['(', ')']));
            let ip = words.find_map(|w| w.parse().ok())?;
            let mac: Mac = words.find_map(|w| w.parse().ok())?;
            mac.is_unicast().then_some((ip, mac))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arp_macos_linux_windows() {
        let macos = "? (192.168.1.1) at 0:1b:2c:3:4:5 on en0 ifscope [ethernet]\n\
                     ? (192.168.1.9) at (incomplete) on en0 ifscope [ethernet]\n\
                     ? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]";
        let linux = "IP address HW type Flags HW address Mask Device\n\
                     192.168.1.1 0x1 0x2 00:1b:2c:03:04:05 * eth0\n\
                     192.168.1.9 0x1 0x0 00:00:00:00:00:00 * eth0";
        let windows = "Interface: 192.168.1.5 --- 0x4\n  Internet Address  Physical Address  Type\n\
                       \x20 192.168.1.1   00-1b-2c-03-04-05   dynamic\n\
                       \x20 224.0.0.22    01-00-5e-00-00-16   static";
        for text in [macos, linux, windows] {
            let table = parse_arp(text);
            assert_eq!(table.len(), 1, "{text}");
            assert_eq!(table[&Ipv4Addr::new(192, 168, 1, 1)].to_string(), "00:1b:2c:03:04:05");
        }
    }

    #[test]
    fn networks() {
        assert_eq!(parse_network("192.168.1.7/24").unwrap().to_string(), "192.168.1.0/24");
        assert_eq!(parse_network(" 10.0.0.1 ").unwrap().prefix_len(), 32);
        assert!(parse_network("chez moi").is_err());
        assert!(is_private("192.168.1.0/24".parse().unwrap()));
        assert!(!is_private("8.8.8.0/24".parse().unwrap()));
        assert!(!is_private("0.0.0.0/0".parse().unwrap()));
    }
}
