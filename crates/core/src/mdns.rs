//! Noms et services annoncés par mDNS (Bonjour, Avahi, Android).
//!
//! Chaque équipement est interrogé en multicast et aussi directement : les téléphones Android
//! ignorent souvent le multicast, et lui seul ne traverse pas un routeur ou un VLAN.

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::{Duration, Instant},
};

use anyhow::Result;
use tokio::{net::UdpSocket, time::timeout};

use crate::{
    dns::{A, PTR, Record, SRV, TXT, parse, question, reverse_name},
    identify::clean,
    net::{self, IpRange},
};

const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const PORT: u16 = 5353;
/// Classe IN, avec demande de réponse directe.
const CLASS: u16 = 0x8001;
/// Liste des services d'un équipement ; les réponses sont ensuite suivies une à une.
const CATALOG: &str = "_services._dns-sd._udp.local";
/// Demandés d'emblée : tous les équipements ne tiennent pas la liste ci-dessus.
const QUERIES: &[&str] = &[
    CATALOG,
    "_companion-link._tcp.local",
    "_device-info._tcp.local",
    "_airplay._tcp.local",
    "_googlecast._tcp.local",
    "_androidtvremote2._tcp.local",
    "_workstation._tcp.local",
    "_ssh._tcp.local",
    "_http._tcp.local",
    "_smb._tcp.local",
    "_ipp._tcp.local",
    "_hap._tcp.local",
];
/// Questions de suivi par équipement, pour borner un répondeur trop bavard.
const MAX_FOLLOW_UPS: usize = 48;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Announce {
    pub hostname: Option<String>,
    pub services: Vec<Service>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Service {
    /// `_airplay._tcp`
    pub kind: String,
    /// Nom donné à ce service, souvent celui de l'appareil.
    pub label: String,
    pub txt: Vec<String>,
}

impl Service {
    /// Valeur non vide d'une clé de la description.
    pub fn get(&self, key: &str) -> Option<String> {
        self.txt.iter().find_map(|entry| {
            let (k, v) = entry.split_once('=')?;
            (k.eq_ignore_ascii_case(key) && !v.trim().is_empty()).then(|| clean(v))
        })
    }
}

/// Interroge les équipements `ips`. Le multicast ne sert que sur un réseau directement connecté.
pub async fn lookup(range: &IpRange, ips: &[Ipv4Addr]) -> HashMap<Ipv4Addr, Announce> {
    query(net::local_address(range), ips).await.unwrap_or_default()
}

async fn query(local: Option<Ipv4Addr>, ips: &[Ipv4Addr]) -> Result<HashMap<Ipv4Addr, Announce>> {
    let socket = net::udp_socket(local)?;
    let mut answers = Answers::default();
    let mut followed: HashMap<Ipv4Addr, HashSet<(String, u16)>> = HashMap::new();
    let mut buf = vec![0; 9000];
    // Trois tours : UDP ne garantit rien, et un téléphone en veille répond tard.
    for _ in 0..3 {
        if local.is_some() {
            for ip in ips {
                send(&socket, GROUP, &reverse_name(*ip), PTR).await;
            }
            for name in QUERIES {
                send(&socket, GROUP, name, PTR).await;
            }
        }
        for ip in ips {
            send(&socket, *ip, &reverse_name(*ip), PTR).await;
            send(&socket, *ip, CATALOG, PTR).await;
        }
        let end = Instant::now() + Duration::from_millis(1400);
        while let Some(left) = end.checked_duration_since(Instant::now()) {
            let Ok(received) = timeout(left, socket.recv_from(&mut buf)).await else {
                break;
            };
            // Sous Windows, une erreur de réception peut venir d'un envoi antérieur refusé.
            let Ok((n, SocketAddr::V4(from))) = received else {
                continue;
            };
            let from = *from.ip();
            if !ips.contains(&from) {
                continue;
            }
            let asked = followed.entry(from).or_default();
            for question in answers.add(from, parse(&buf[..n]).unwrap_or_default()) {
                if asked.len() < MAX_FOLLOW_UPS && asked.insert(question.clone()) {
                    send(&socket, from, &question.0, question.1).await;
                }
            }
        }
    }
    Ok(answers.by_device(ips))
}

async fn send(socket: &UdpSocket, to: Ipv4Addr, name: &str, kind: u16) {
    // Un équipement injoignable ne doit pas interrompre les autres questions.
    socket
        .send_to(&question(name, kind, CLASS), (IpAddr::V4(to), PORT))
        .await
        .ok();
}

#[derive(Debug)]
struct Instance {
    from: Ipv4Addr,
    host: Option<String>,
    service: Service,
}

#[derive(Debug, Default)]
struct Answers {
    /// Nom d'hôte annoncé par l'équipement pour sa propre adresse.
    reverse: HashMap<Ipv4Addr, String>,
    direct: HashMap<Ipv4Addr, String>,
    addresses: HashMap<String, Ipv4Addr>,
    instances: HashMap<String, Instance>,
}

impl Answers {
    /// Range une réponse et renvoie les questions à poser ensuite à son auteur.
    fn add(&mut self, from: Ipv4Addr, records: Vec<Record>) -> Vec<(String, u16)> {
        let mut next = Vec::new();
        let reverse = reverse_name(from);
        for record in records {
            match record {
                Record::Ptr { name, target } if name.eq_ignore_ascii_case(&reverse) => {
                    self.reverse.insert(from, target);
                }
                Record::Ptr { name, target } if name.eq_ignore_ascii_case(CATALOG) => {
                    if target.starts_with('_') && target.ends_with(".local") {
                        next.push((target, PTR));
                    }
                }
                Record::Ptr { target, .. } => {
                    if let Some(instance) = self.instance(&target, from) {
                        let label = instance.service.label.clone();
                        if instance.service.txt.is_empty() {
                            next.push((target.clone(), TXT));
                        }
                        if instance.host.is_none() {
                            next.push((target.clone(), SRV));
                        }
                        // Les appareils Apple donnent leur modèle sous leur propre nom.
                        if ["_companion-link", "_airplay"].iter().any(|s| target.contains(s)) {
                            next.push((format!("{label}._device-info._tcp.local"), TXT));
                        }
                    }
                }
                Record::Srv { name, host } => {
                    if !self.addresses.contains_key(&host.to_lowercase()) {
                        next.push((host.clone(), A));
                    }
                    if let Some(instance) = self.instance(&name, from) {
                        instance.host = Some(host);
                    }
                }
                Record::Txt { name, entries } => {
                    if let Some(instance) = self.instance(&name, from) {
                        instance.service.txt = entries;
                    }
                }
                Record::A { name, ip } => {
                    if ip == from {
                        self.direct.entry(ip).or_insert_with(|| name.clone());
                    }
                    self.addresses.insert(name.to_lowercase(), ip);
                }
            }
        }
        next
    }

    fn instance(&mut self, full: &str, from: Ipv4Addr) -> Option<&mut Instance> {
        let (label, kind) = full.split_once("._")?;
        let kind = format!("_{}", kind.strip_suffix(".local")?);
        if label.is_empty() || !(kind.ends_with("._tcp") || kind.ends_with("._udp")) {
            return None;
        }
        // AirPlay audio préfixe le nom par une adresse MAC : `AABBCCDDEEFF@Salon`.
        let label = label.split_once('@').map_or(label, |(_, name)| name);
        Some(self.instances.entry(full.to_lowercase()).or_insert_with(|| Instance {
            from,
            host: None,
            service: Service {
                kind: kind.to_lowercase(),
                label: clean(label),
                txt: vec![],
            },
        }))
    }

    /// Attribue chaque service à l'adresse de son hôte, et non à celle qui a répondu : entre deux
    /// VLAN, un routeur relaie souvent les annonces des autres.
    fn by_device(self, ips: &[Ipv4Addr]) -> HashMap<Ipv4Addr, Announce> {
        let mut found: HashMap<Ipv4Addr, Announce> = HashMap::new();
        for instance in self.instances.into_values() {
            let host = instance.host.map(|h| h.to_lowercase());
            let ip = host
                .and_then(|h| self.addresses.get(&h).copied())
                .unwrap_or(instance.from);
            if ips.contains(&ip) {
                found.entry(ip).or_default().services.push(instance.service);
            }
        }
        for announce in found.values_mut() {
            announce
                .services
                .sort_by(|a, b| (&a.kind, &a.label).cmp(&(&b.kind, &b.label)));
        }
        // Le nom lié à l'adresse prime sur celui, parfois arbitraire, d'un service.
        for (ip, name) in self.direct.into_iter().chain(self.reverse) {
            let name = clean(name.trim_end_matches('.').trim_end_matches(".local"));
            if !name.is_empty() {
                found.entry(ip).or_default().hostname = Some(name);
            }
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 11);
    const ROUTER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);

    /// Transforme une question en réponse à un enregistrement ; le nom y est compressé.
    fn reply(name: &str, kind: u16, content: &[u8]) -> Vec<u8> {
        let mut packet = question(name, kind, CLASS);
        packet[7] = 1;
        packet.extend([0xc0, 12, 0, kind as u8, 0, 1, 0, 0, 0, 10, 0, content.len() as u8]);
        packet.extend(content);
        packet
    }

    fn announces(packets: &[(Ipv4Addr, Vec<u8>)]) -> HashMap<Ipv4Addr, Announce> {
        let mut answers = Answers::default();
        for (from, packet) in packets {
            answers.add(*from, parse(packet).unwrap());
        }
        answers.by_device(&[IP, ROUTER])
    }

    #[test]
    fn reads_the_hostname() {
        let packet = reply(&reverse_name(IP), PTR, b"\x07rock-5b\x05local\0");
        assert_eq!(announces(&[(IP, packet)])[&IP].hostname.as_deref(), Some("rock-5b"));
        // Un équipement ne peut pas renommer son voisin.
        let other = reply("12.1.168.192.in-addr.arpa", PTR, b"\x07rock-5b\x05local\0");
        assert!(announces(&[(IP, other)]).is_empty());
    }

    #[test]
    fn reads_services() {
        let packet = reply("x._googlecast._tcp.local", TXT, b"\x04id=1\x0dmd=Chromecast");
        let found = announces(&[(IP, packet)]);
        let service = &found[&IP].services[0];
        assert_eq!(
            (service.kind.as_str(), service.label.as_str()),
            ("_googlecast._tcp", "x")
        );
        assert_eq!(service.get("md").as_deref(), Some("Chromecast"));
    }

    #[test]
    fn follows_the_service_list() {
        let mut answers = Answers::default();
        let list = reply(CATALOG, PTR, b"\x0f_nearbypresence\x04_tcp\x05local\0");
        let next = answers.add(IP, parse(&list).unwrap());
        assert_eq!(next, [("_nearbypresence._tcp.local".to_owned(), PTR)]);
    }

    #[test]
    fn credits_the_host_behind_a_repeater() {
        // Le routeur relaie l'annonce d'un équipement d'un autre VLAN.
        let srv = reply("Salon._airplay._tcp.local", SRV, b"\0\0\0\0\x1b\x58\x02tv\x05local\0");
        let address = reply("tv.local", A, &IP.octets());
        let found = announces(&[(ROUTER, srv), (ROUTER, address)]);
        assert_eq!(found[&IP].services[0].label, "Salon");
        assert!(!found.contains_key(&ROUTER));
    }

    #[test]
    fn keeps_dots_in_service_names() {
        let packet = question("M. Durand._airplay._tcp.local", TXT, CLASS);
        assert_eq!(&packet[12..22], b"\x09M. Durand");
    }

    #[test]
    fn survives_malformed_packets() {
        assert_eq!(parse(&[]), None);
        // Nom compressé qui pointe sur lui-même.
        let mut looping = vec![0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xc0, 12];
        looping.extend([0; 10]);
        assert_eq!(parse(&looping), Some(vec![]));
        let whole = reply("Salon._airplay._tcp.local", SRV, b"\0\0\0\0\x1b\x58\x02tv\x05local\0");
        for n in 0..whole.len() {
            parse(&whole[..n]);
        }
    }
}
