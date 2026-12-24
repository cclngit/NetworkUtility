//! Reconnaissance des PC Windows et de leurs voisins : NetBIOS, SMB, WS-Discovery et ping.
//!
//! Aucun compte n'est utilisé : ces protocoles donnent le nom et la version avant toute
//! authentification. NetBIOS, SMB et le ping traversent les routeurs ; WS-Discovery, non.

use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr},
    process::Stdio,
    time::{Duration, Instant},
};

use reqwest::{Client, Url};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

use crate::{
    device::Mac,
    identify::{clean, read_limited},
    net::{self, IpRange},
};

/// Durée de vie (TTL) reçue en réponse à un ping : 128 au départ pour Windows, 64 pour Linux,
/// Android et Apple, 255 pour beaucoup d'équipements réseau.
pub async fn ping(ip: Ipv4Addr) -> Option<u8> {
    let args: &[&str] = if cfg!(windows) {
        &["-n", "1", "-w", "1000"]
    } else if cfg!(target_os = "macos") {
        &["-n", "-c", "1", "-t", "1"]
    } else {
        &["-n", "-c", "1", "-W", "1"]
    };
    let mut command = net::command("ping");
    command
        .args(args)
        .arg(ip.to_string())
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    let out = timeout(Duration::from_secs(3), command.output()).await.ok()?.ok()?;
    parse_ttl(&String::from_utf8_lossy(&out.stdout))
}

fn parse_ttl(output: &str) -> Option<u8> {
    let lower = output.to_ascii_lowercase();
    let value = lower.split("ttl=").nth(1)?;
    value.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct NetBios {
    pub name: String,
    pub workgroup: Option<String>,
    /// Absente avec Samba, qui n'en donne pas.
    pub mac: Option<Mac>,
}

/// Demande à chaque équipement son nom NetBIOS.
pub async fn netbios(ips: &[Ipv4Addr]) -> HashMap<Ipv4Addr, NetBios> {
    let mut query = vec![0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 32, b'C', b'K'];
    query.extend([b'A'; 30]);
    query.extend([0, 0, 0x21, 0, 1]);
    let mut found = HashMap::new();
    let Ok(socket) = net::udp_socket(None) else {
        return found;
    };
    let mut buf = [0; 2048];
    for _ in 0..2 {
        for ip in ips {
            socket.send_to(&query, (*ip, 137)).await.ok();
        }
        let end = Instant::now() + Duration::from_millis(1000);
        while let Some(left) = end.checked_duration_since(Instant::now()) {
            let Ok(received) = timeout(left, socket.recv_from(&mut buf)).await else {
                break;
            };
            if let Ok((n, SocketAddr::V4(from))) = received
                && ips.contains(from.ip())
                && let Some(reply) = parse_netbios(&buf[..n])
            {
                found.insert(*from.ip(), reply);
            }
        }
    }
    found
}

fn parse_netbios(data: &[u8]) -> Option<NetBios> {
    let count = usize::from(*data.get(56)?);
    let entries = data.get(57..57 + count * 18)?;
    let mut found = NetBios::default();
    for entry in entries.as_chunks::<18>().0 {
        let name = clean(&String::from_utf8_lossy(&entry[..15]));
        let group = entry[16] & 0x80 != 0;
        match (entry[15], group) {
            (0, false) if found.name.is_empty() => found.name = name,
            (0, true) if found.workgroup.is_none() => found.workgroup = Some(name),
            _ => {}
        }
    }
    let mac = data.get(57 + count * 18..63 + count * 18)?;
    found.mac = Some(Mac(mac.try_into().ok()?)).filter(|mac| mac.is_unicast());
    (!found.name.is_empty()).then_some(found)
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Smb {
    pub name: String,
    pub domain: String,
    /// Numéro de build de Windows ; sans signification avec d'autres serveurs.
    pub build: u16,
}

impl Smb {
    /// De Windows XP à aujourd'hui. Samba annonce 0, d'autres serveurs une valeur quelconque.
    pub fn is_windows(&self) -> bool {
        (2600..60_000).contains(&self.build)
    }
}

/// Lit le nom et la version annoncés par le partage de fichiers, puis coupe la connexion avant
/// toute authentification.
pub async fn smb(ip: Ipv4Addr) -> Option<Smb> {
    smb_at((ip, 445).into()).await
}

async fn smb_at(address: SocketAddr) -> Option<Smb> {
    let exchange = async {
        let mut stream = TcpStream::connect(address).await.ok()?;
        // Dialectes 2.0.2 à 3.0.2 ; un GUID nul convient à un client qui ne va pas plus loin.
        let mut negotiate = vec![36, 0, 4, 0, 1, 0, 0, 0];
        negotiate.extend([0; 28]);
        negotiate.extend([0x02, 0x02, 0x10, 0x02, 0x00, 0x03, 0x02, 0x03]);
        smb_request(&mut stream, 0, 0, &negotiate).await?;

        let token = ntlm_negotiate();
        let mut setup = vec![25, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 88, 0, token.len() as u8, 0];
        setup.extend([0; 8]);
        setup.extend(token);
        let reply = smb_request(&mut stream, 1, 1, &setup).await?;
        parse_challenge(&reply)
    };
    timeout(Duration::from_secs(3), exchange).await.ok()?
}

async fn smb_request(stream: &mut TcpStream, command: u8, id: u8, body: &[u8]) -> Option<Vec<u8>> {
    let mut packet = vec![0, 0];
    packet.extend(((64 + body.len()) as u16).to_be_bytes());
    let mut header = [0; 64];
    header[..6].copy_from_slice(&[0xfe, b'S', b'M', b'B', 64, 0]);
    header[12] = command;
    header[14] = 1;
    header[24] = id;
    packet.extend(header);
    packet.extend(body);
    stream.write_all(&packet).await.ok()?;
    let mut size = [0; 4];
    stream.read_exact(&mut size).await.ok()?;
    let size = u32::from_be_bytes([0, size[1], size[2], size[3]]) as usize;
    if size > 64 * 1024 {
        return None;
    }
    let mut reply = vec![0; size];
    stream.read_exact(&mut reply).await.ok()?;
    Some(reply)
}

/// Première étape de NTLM, qui n'envoie ni nom ni mot de passe, dans son enveloppe SPNEGO.
fn ntlm_negotiate() -> Vec<u8> {
    let der = |tag: u8, content: &[u8]| {
        let mut out = vec![tag, content.len() as u8];
        out.extend(content);
        out
    };
    let mut message = b"NTLMSSP\0\x01\0\0\0".to_vec();
    message.extend(0xa288_8207_u32.to_le_bytes());
    message.extend([0; 16]);
    message.extend([10, 0, 0, 0, 0, 0, 0, 15]);
    let mechanisms = der(0xa0, &der(0x30, &[6, 10, 0x2b, 6, 1, 4, 1, 0x82, 0x37, 2, 2, 10]));
    let token = der(0xa2, &der(4, &message));
    let init = der(0xa0, &der(0x30, &[mechanisms, token].concat()));
    der(0x60, &[vec![6, 6, 0x2b, 6, 1, 5, 5, 2], init].concat())
}

/// Lit la réponse NTLM (« challenge ») : nom, domaine et version de Windows.
fn parse_challenge(reply: &[u8]) -> Option<Smb> {
    const MAGIC: &[u8] = b"NTLMSSP\0\x02\0\0\0";
    let start = reply.windows(MAGIC.len()).position(|w| w == MAGIC)?;
    let message = &reply[start..];
    let word = |at: usize| Some(u16::from_le_bytes([*message.get(at)?, *message.get(at + 1)?]));
    let mut found = Smb {
        build: word(50)?,
        ..Default::default()
    };
    let mut at = usize::from(word(44)?);
    let end = at + usize::from(word(40)?);
    while at < end {
        let (id, len) = (word(at)?, usize::from(word(at + 2)?));
        let value = message.get(at + 4..at + 4 + len)?;
        let units: Vec<u16> = value
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let text = clean(&String::from_utf16_lossy(&units));
        match id {
            0 => break,
            1 => found.name = text,
            2 => found.domain = text,
            _ => {}
        }
        at += 4 + len;
    }
    Some(found)
}

/// Édition de Windows d'après son numéro de build.
pub fn edition(build: u16) -> &'static str {
    match build {
        20348 => "Windows Server 2022",
        22000.. => "Windows 11",
        10240.. => "Windows 10",
        9200..=9600 => "Windows 8",
        7600..=7601 => "Windows 7",
        _ => "Windows",
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Wsd {
    pub computer: bool,
    pub printer: bool,
    pub camera: bool,
    pub name: Option<String>,
}

/// Interroge les PC Windows, imprimantes et caméras ONVIF du réseau directement connecté.
pub async fn wsd(range: &IpRange, client: &Client) -> HashMap<Ipv4Addr, Wsd> {
    let mut found = HashMap::new();
    let Some(local) = net::local_address(range) else {
        return found;
    };
    let Ok(socket) = net::udp_socket(Some(local)) else {
        return found;
    };
    let probe = envelope(
        "urn:schemas-xmlsoap-org:ws:2005:04:discovery",
        "http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe",
        "<d:Probe/>",
    );
    let mut replies: HashMap<Ipv4Addr, String> = HashMap::new();
    let mut buf = vec![0; 16 * 1024];
    for _ in 0..2 {
        let group = Ipv4Addr::new(239, 255, 255, 250);
        socket.send_to(probe.as_bytes(), (group, 3702)).await.ok();
        let end = Instant::now() + Duration::from_millis(1200);
        while let Some(left) = end.checked_duration_since(Instant::now()) {
            let Ok(received) = timeout(left, socket.recv_from(&mut buf)).await else {
                break;
            };
            if let Ok((n, SocketAddr::V4(from))) = received
                && range.contains(*from.ip())
                && replies.len() < 512
            {
                replies.insert(*from.ip(), String::from_utf8_lossy(&buf[..n]).into_owned());
            }
        }
    }
    for (ip, reply) in replies {
        let mut device = parse_types(&reply);
        if device.computer {
            device.name = computer_name(client, ip, &reply).await;
        }
        found.insert(ip, device);
    }
    found
}

fn parse_types(reply: &str) -> Wsd {
    let types = element(reply, "Types").unwrap_or_default();
    Wsd {
        computer: types.contains("Computer"),
        printer: types.contains("PrintDevice"),
        camera: types.contains("NetworkVideo"),
        name: None,
    }
}

/// Demande son nom à un PC, seulement à l'adresse d'où vient sa réponse.
async fn computer_name(client: &Client, ip: Ipv4Addr, reply: &str) -> Option<String> {
    let addresses = element(reply, "XAddrs")?;
    let url = addresses.split_whitespace().find_map(|a| {
        let url: Url = a.parse().ok()?;
        (url.scheme() == "http" && url.host_str() == Some(&ip.to_string())).then_some(url)
    })?;
    let id = element(reply, "Address").filter(|id| id.starts_with("urn:uuid:") && !id.contains(['<', '&', '"']))?;
    let request = client
        .post(url)
        .header("Content-Type", "application/soap+xml")
        .body(envelope(&id, "http://schemas.xmlsoap.org/ws/2004/09/transfer/Get", ""));
    let body = read_limited(request.send().await.ok()?).await;
    // « PC-SALON/Workgroup:MAISON »
    let name = element(&body, "Computer")?;
    let name = clean(name.split(['/', '\\']).next()?);
    (!name.is_empty()).then_some(name)
}

fn envelope(to: &str, action: &str, body: &str) -> String {
    // L'identifiant ne sert qu'à relier une réponse à sa question.
    let id = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let id = format!("{id:032x}");
    let id = [&id[..8], &id[8..12], &id[12..16], &id[16..20], &id[20..]].join("-");
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
         <s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" \
         xmlns:a=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" \
         xmlns:d=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\"><s:Header>\
         <a:To>{to}</a:To><a:Action>{action}</a:Action><a:MessageID>urn:uuid:{id}</a:MessageID>\
         <a:ReplyTo><a:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>\
         </s:Header><s:Body>{body}</s:Body></s:Envelope>"
    )
}

/// Contenu du premier élément XML `name`, quel que soit son préfixe d'espace de noms.
fn element(xml: &str, name: &str) -> Option<String> {
    xml.split('<').find_map(|part| {
        let (tag, text) = part.split_once('>')?;
        let tag = tag.split_whitespace().next()?;
        let local = tag.rsplit(':').next()?;
        (local == name && !tag.starts_with('/') && !text.trim().is_empty()).then(|| text.trim().to_owned())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_ttl_in_any_language() {
        assert_eq!(
            parse_ttl("64 bytes from 10.0.0.1: icmp_seq=0 ttl=64 time=1 ms"),
            Some(64)
        );
        assert_eq!(
            parse_ttl("Réponse de 10.0.0.1 : octets=32 temps<1ms TTL=128"),
            Some(128)
        );
        assert_eq!(parse_ttl("Request timeout for icmp_seq 0"), None);
    }

    fn netbios_reply(mac: [u8; 6]) -> Vec<u8> {
        let mut data = vec![0; 56];
        data.push(3);
        for (name, suffix, flags) in [("PC-SALON", 0x20, 4), ("PC-SALON", 0, 4), ("MAISON", 0, 0x84)] {
            data.extend(format!("{name:<15}").bytes());
            data.extend([suffix, flags, 0]);
        }
        data.extend(mac);
        data
    }

    #[test]
    fn reads_netbios() {
        let reply = netbios_reply([0, 0x1b, 0x2c, 3, 4, 5]);
        let found = parse_netbios(&reply).unwrap();
        assert_eq!(
            (found.name.as_str(), found.workgroup.as_deref()),
            ("PC-SALON", Some("MAISON"))
        );
        assert_eq!(found.mac.unwrap().to_string(), "00:1b:2c:03:04:05");
        assert_eq!(parse_netbios(&netbios_reply([0; 6])).unwrap().mac, None);
        for n in 0..reply.len() {
            assert_eq!(parse_netbios(&reply[..n]), None);
        }
    }

    #[test]
    fn reads_the_smb_challenge() {
        let mut message = vec![0; 56];
        message[..12].copy_from_slice(b"NTLMSSP\0\x02\0\0\0");
        message[48] = 10;
        message[50..52].copy_from_slice(&26100_u16.to_le_bytes());
        for (id, text) in [(2_u16, "MAISON"), (1, "PC-SALON"), (0, "")] {
            message.extend(id.to_le_bytes());
            message.extend((text.len() as u16 * 2).to_le_bytes());
            message.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
        }
        let len = (message.len() - 56) as u16;
        message[40..42].copy_from_slice(&len.to_le_bytes());
        message[44] = 56;
        let reply = [vec![1, 2, 3], message].concat();
        let found = parse_challenge(&reply).unwrap();
        assert_eq!((found.name.as_str(), found.domain.as_str()), ("PC-SALON", "MAISON"));
        assert_eq!(edition(found.build), "Windows 11");
        for n in 0..reply.len() {
            parse_challenge(&reply[..n]);
        }
    }

    /// Contre un vrai serveur : `NETUTIL_TEST_SMB=127.0.0.1:4450 cargo test -- --ignored smb`.
    #[tokio::test]
    #[ignore = "demande un serveur SMB"]
    async fn talks_to_an_smb_server() {
        let address = std::env::var("NETUTIL_TEST_SMB").unwrap().parse().unwrap();
        let found = smb_at(address).await.expect("réponse NTLM");
        println!("{found:?}");
        assert!(!found.name.is_empty());
    }

    #[test]
    fn builds_a_valid_spnego_token() {
        let token = ntlm_negotiate();
        assert_eq!(token[0], 0x60);
        assert_eq!(usize::from(token[1]), token.len() - 2);
        assert!(token.len() < 128, "longueurs DER sur un octet");
    }

    #[test]
    fn reads_wsd_types() {
        let reply = "<s:Body><d:ProbeMatch><d:Types>wsdp:Device pub:Computer</d:Types></d:ProbeMatch>";
        assert!(parse_types(reply).computer);
        assert!(parse_types("<Types>dn:NetworkVideoTransmitter</Types>").camera);
        assert_eq!(
            element("<pub:Computer>PC/Workgroup:X</pub:Computer>", "Computer").unwrap(),
            "PC/Workgroup:X"
        );
    }
}
