//! Noms donnés par les serveurs DNS du réseau local, et format des messages DNS.
//!
//! La box ou le routeur qui distribue les adresses connaît le nom de chaque appareil (DHCP) et
//! le publie souvent dans son DNS. Le DNS configuré sur cette machine peut l'ignorer, par exemple
//! si c'est un Pi-hole ou un DNS public : on interroge donc directement ceux du réseau.

use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr},
    time::{Duration, Instant},
};

use tokio::time::timeout;

use crate::{identify::clean, net};

pub(crate) const A: u16 = 1;
pub(crate) const PTR: u16 = 12;
pub(crate) const TXT: u16 = 16;
pub(crate) const SRV: u16 = 33;
const IN: u16 = 1;

#[derive(Debug, PartialEq)]
pub(crate) enum Record {
    Ptr { name: String, target: String },
    Srv { name: String, host: String },
    Txt { name: String, entries: Vec<String> },
    A { name: String, ip: Ipv4Addr },
}

/// Demande le nom de chaque adresse à `servers`, par ordre de préférence.
pub async fn reverse(servers: &[Ipv4Addr], ips: &[Ipv4Addr]) -> HashMap<Ipv4Addr, String> {
    let mut found: HashMap<Ipv4Addr, (usize, String)> = HashMap::new();
    let Ok(socket) = net::udp_socket(None) else {
        return HashMap::new();
    };
    let mut buf = [0; 2048];
    // Deux tours : UDP ne garantit pas la livraison.
    for _ in 0..2 {
        for server in servers {
            for ip in ips {
                let mut query = question(&reverse_name(*ip), PTR, IN);
                query[2] = 1; // récursion demandée, comme tout client ordinaire
                socket.send_to(&query, (*server, 53)).await.ok();
            }
        }
        let end = Instant::now() + Duration::from_millis(1000);
        while let Some(left) = end.checked_duration_since(Instant::now()) {
            let Ok(received) = timeout(left, socket.recv_from(&mut buf)).await else {
                break;
            };
            let Ok((n, SocketAddr::V4(from))) = received else {
                continue;
            };
            let Some(rank) = servers.iter().position(|s| s == from.ip()) else {
                continue;
            };
            for (ip, name) in names(&buf[..n], ips) {
                let better = found.get(&ip).is_none_or(|(known, _)| rank < *known);
                if better {
                    found.insert(ip, (rank, name));
                }
            }
        }
    }
    found.into_iter().map(|(ip, (_, name))| (ip, name)).collect()
}

fn names(packet: &[u8], ips: &[Ipv4Addr]) -> Vec<(Ipv4Addr, String)> {
    let records = parse(packet).unwrap_or_default();
    let name = |record| {
        let Record::Ptr { name, target } = record else {
            return None;
        };
        let ip = ips.iter().find(|ip| reverse_name(**ip).eq_ignore_ascii_case(&name))?;
        let host = local_name(&target);
        (!host.is_empty()).then_some((*ip, host))
    };
    records.into_iter().filter_map(name).collect()
}

/// Nom sans le domaine que les box ajoutent (`pixel-9.home`). Les autres domaines sont gardés.
pub(crate) fn local_name(name: &str) -> String {
    let name = clean(name.trim_end_matches('.'));
    let domains = [
        ".home.arpa",
        ".fritz.box",
        ".localdomain",
        ".internal",
        ".local",
        ".home",
        ".lan",
    ];
    let short = domains.iter().find_map(|d| name.strip_suffix(d));
    short.map(str::to_owned).unwrap_or(name)
}

pub(crate) fn reverse_name(ip: Ipv4Addr) -> String {
    let [a, b, c, d] = ip.octets();
    format!("{d}.{c}.{b}.{a}.in-addr.arpa")
}

pub(crate) fn question(name: &str, kind: u16, class: u16) -> Vec<u8> {
    let mut packet = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    // Le nom d'un service peut contenir des points : il ne forme qu'une seule étiquette.
    let (first, rest) = match name.split_once("._") {
        Some((label, _)) if !name.starts_with('_') => (Some(label), &name[label.len() + 1..]),
        _ => (None, name),
    };
    for label in first.into_iter().chain(rest.split('.')) {
        let bytes = &label.as_bytes()[..label.len().min(63)];
        packet.push(bytes.len() as u8);
        packet.extend(bytes);
    }
    packet.push(0);
    packet.extend(kind.to_be_bytes());
    packet.extend(class.to_be_bytes());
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

pub(crate) fn parse(data: &[u8]) -> Option<Vec<Record>> {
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
            A if len == 4 => records.push(Record::A {
                name,
                ip: Ipv4Addr::new(content[0], content[1], content[2], content[3]),
            }),
            PTR => {
                if let Some((target, _)) = read_name(data, start) {
                    records.push(Record::Ptr { name, target });
                }
            }
            SRV => {
                if let Some((host, _)) = read_name(data, start + 6) {
                    records.push(Record::Srv { name, host });
                }
            }
            TXT => {
                let (mut entries, mut rest) = (Vec::new(), content);
                while let Some((&len, tail)) = rest.split_first() {
                    let Some(entry) = tail.get(..usize::from(len)) else {
                        break;
                    };
                    if len > 0 {
                        entries.push(String::from_utf8_lossy(entry).into_owned());
                    }
                    rest = &tail[usize::from(len)..];
                }
                records.push(Record::Txt { name, entries });
            }
            _ => {}
        }
    }
    Some(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_names_given_by_the_router() {
        let ip = Ipv4Addr::new(192, 168, 1, 66);
        let mut packet = question(&reverse_name(ip), PTR, IN);
        packet[7] = 1;
        let name = b"\x0cpixel-11-pro\x04home\0";
        packet.extend([0xc0, 12, 0, 12, 0, 1, 0, 0, 0, 10, 0, name.len() as u8]);
        packet.extend(name);
        assert_eq!(names(&packet, &[ip]), [(ip, "pixel-11-pro".to_owned())]);
        // Réponse au sujet d'une adresse qui n'a pas été demandée.
        assert!(names(&packet, &[Ipv4Addr::new(192, 168, 1, 67)]).is_empty());
    }

    #[test]
    fn keeps_real_domains() {
        assert_eq!(local_name("srv1.exemple.fr."), "srv1.exemple.fr");
        assert_eq!(local_name("nas.lan"), "nas");
        assert_eq!(local_name("pi.hole"), "pi.hole");
    }
}
