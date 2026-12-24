//! Noms et modèles annoncés par mDNS (Bonjour, Avahi). C'est souvent la seule façon de connaître
//! le nom d'un équipement quand la box ne tient pas de DNS local.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
    time::{Duration, Instant},
};

use anyhow::Result;
use tokio::{net::UdpSocket, time::timeout};

use crate::{
    identify::clean,
    net::{self, IpRange},
};

const GROUP: (Ipv4Addr, u16) = (Ipv4Addr::new(224, 0, 0, 251), 5353);
const PTR: u16 = 12;
const TXT: u16 = 16;
/// Services dont la description (TXT) contient un modèle, ou qui révèlent un nom d'hôte.
const QUERIES: &[&str] = &[
    "_workstation._tcp.local",
    "_ssh._tcp.local",
    "_http._tcp.local",
    "_smb._tcp.local",
    "_googlecast._tcp.local",
    "_airplay._tcp.local",
    "_ipp._tcp.local",
    "_hap._tcp.local",
];

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Announce {
    pub hostname: Option<String>,
    pub model: Option<String>,
}

#[derive(Debug, PartialEq)]
enum Record {
    Ptr { name: String, target: String },
    Txt(Vec<String>),
    A { name: String, ip: Ipv4Addr },
}

/// Interroge les équipements `ips`. Sans effet si la plage n'est pas directement connectée.
pub async fn lookup(range: &IpRange, ips: &[Ipv4Addr]) -> HashMap<Ipv4Addr, Announce> {
    let local = net::interfaces()
        .unwrap_or_default()
        .into_iter()
        .find(|i| range.overlaps(i.net));
    match local {
        Some(local) => query(local.net.addr(), ips).await.unwrap_or_default(),
        None => HashMap::new(),
    }
}

async fn query(local: Ipv4Addr, ips: &[Ipv4Addr]) -> Result<HashMap<Ipv4Addr, Announce>> {
    let socket = UdpSocket::bind((local, 0)).await?;
    let mut found: HashMap<Ipv4Addr, Announce> = HashMap::new();
    let mut buf = vec![0; 9000];
    // Deux tours : UDP ne garantit pas la livraison.
    for _ in 0..2 {
        for ip in ips {
            socket.send_to(&question(&reverse_name(*ip)), GROUP).await?;
        }
        for name in QUERIES {
            socket.send_to(&question(name), GROUP).await?;
        }
        let end = Instant::now() + Duration::from_millis(1500);
        while let Some(left) = end.checked_duration_since(Instant::now()) {
            let Ok(received) = timeout(left, socket.recv_from(&mut buf)).await else {
                break;
            };
            // Sous Windows, une erreur de réception peut venir d'un envoi antérieur refusé.
            let Ok((n, from)) = received else { continue };
            if let IpAddr::V4(from) = from.ip()
                && ips.contains(&from)
            {
                merge(
                    found.entry(from).or_default(),
                    from,
                    &parse(&buf[..n]).unwrap_or_default(),
                );
            }
        }
    }
    Ok(found)
}

/// Ne retient d'une réponse que ce qui concerne l'équipement qui l'a envoyée.
fn merge(announce: &mut Announce, from: Ipv4Addr, records: &[Record]) {
    let reverse = reverse_name(from);
    for record in records {
        let host = match record {
            Record::Ptr { name, target } if name.eq_ignore_ascii_case(&reverse) => target,
            Record::A { name, ip } if *ip == from => name,
            Record::Txt(entries) => {
                // `md` : Google Cast et HomeKit ; `ty` : imprimantes ; `model` : AirPlay.
                let value = |key: &str| {
                    entries.iter().find_map(|e| {
                        let (k, v) = e.split_once('=')?;
                        (k.eq_ignore_ascii_case(key) && !v.trim().is_empty()).then(|| clean(v))
                    })
                };
                if announce.model.is_none() {
                    announce.model = value("ty").or_else(|| value("md")).or_else(|| value("model"));
                }
                continue;
            }
            _ => continue,
        };
        let host = clean(host.trim_end_matches('.').trim_end_matches(".local"));
        if announce.hostname.is_none() && !host.is_empty() {
            announce.hostname = Some(host);
        }
    }
}

fn reverse_name(ip: Ipv4Addr) -> String {
    let [a, b, c, d] = ip.octets();
    format!("{d}.{c}.{b}.{a}.in-addr.arpa")
}

fn question(name: &str) -> Vec<u8> {
    let mut packet = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        packet.push(label.len() as u8);
        packet.extend(label.as_bytes());
    }
    // Type PTR, classe IN, avec demande de réponse directe.
    packet.extend([0, 0, PTR as u8, 0x80, 1]);
    packet
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*data.get(at)?, *data.get(at + 1)?]))
}

/// Lit un nom DNS, éventuellement compressé, et renvoie la position qui le suit.
fn read_name(data: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut after = None;
    // Borne les sauts : un paquet malveillant peut les faire boucler.
    for _ in 0..64 {
        let len = *data.get(at)? as usize;
        if len == 0 {
            return Some((labels.join("."), after.unwrap_or(at + 1)));
        }
        if len & 0xc0 == 0xc0 {
            after.get_or_insert(at + 2);
            at = (len & 0x3f) << 8 | *data.get(at + 1)? as usize;
            continue;
        }
        labels.push(String::from_utf8_lossy(data.get(at + 1..at + 1 + len)?).into_owned());
        at += 1 + len;
    }
    None
}

fn parse(data: &[u8]) -> Option<Vec<Record>> {
    let mut at = 12;
    for _ in 0..u16_at(data, 4)? {
        at = read_name(data, at)?.1 + 4;
    }
    let count = u32::from(u16_at(data, 6)?) + u32::from(u16_at(data, 8)?) + u32::from(u16_at(data, 10)?);
    let mut records = Vec::new();
    for _ in 0..count {
        let Some((name, next)) = read_name(data, at) else { break };
        let (Some(kind), Some(len)) = (u16_at(data, next), u16_at(data, next + 8)) else {
            break;
        };
        let start = next + 10;
        at = start + usize::from(len);
        let Some(content) = data.get(start..at) else { break };
        match kind {
            1 if len == 4 => records.push(Record::A {
                name,
                ip: Ipv4Addr::new(content[0], content[1], content[2], content[3]),
            }),
            PTR => {
                if let Some((target, _)) = read_name(data, start) {
                    records.push(Record::Ptr { name, target });
                }
            }
            TXT => {
                let (mut entries, mut rest) = (Vec::new(), content);
                while let Some((&len, tail)) = rest.split_first() {
                    let Some(entry) = tail.get(..usize::from(len)) else {
                        break;
                    };
                    entries.push(String::from_utf8_lossy(entry).into_owned());
                    rest = &tail[usize::from(len)..];
                }
                records.push(Record::Txt(entries));
            }
            _ => {}
        }
    }
    Some(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    const IP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 11);

    /// Transforme une question en réponse à un enregistrement ; le nom y est compressé.
    fn reply(name: &str, kind: u16, content: &[u8]) -> Vec<u8> {
        let mut packet = question(name);
        packet[7] = 1;
        packet.extend([0xc0, 12, 0, kind as u8, 0, 1, 0, 0, 0, 10, 0, content.len() as u8]);
        packet.extend(content);
        packet
    }

    fn announce(packet: &[u8]) -> Announce {
        let mut announce = Announce::default();
        merge(&mut announce, IP, &parse(packet).unwrap());
        announce
    }

    #[test]
    fn reads_the_hostname() {
        let packet = reply(&reverse_name(IP), PTR, b"\x07rock-5b\x05local\0");
        assert_eq!(announce(&packet).hostname.as_deref(), Some("rock-5b"));
        // Un équipement ne peut pas renommer son voisin.
        let other = reply("12.1.168.192.in-addr.arpa", PTR, b"\x07rock-5b\x05local\0");
        assert_eq!(announce(&other), Announce::default());
    }

    #[test]
    fn reads_the_model() {
        let packet = reply("x._googlecast._tcp.local", TXT, b"\x04id=1\x0dmd=Chromecast");
        assert_eq!(announce(&packet).model.as_deref(), Some("Chromecast"));
    }

    #[test]
    fn survives_malformed_packets() {
        assert_eq!(parse(&[]), None);
        // Nom compressé qui pointe sur lui-même.
        let mut looping = vec![0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xc0, 12];
        looping.extend([0; 10]);
        assert_eq!(parse(&looping), Some(vec![]));
        let whole = reply(&reverse_name(IP), PTR, b"\x07rock-5b\x05local\0");
        for n in 0..whole.len() {
            parse(&whole[..n]);
        }
    }
}
