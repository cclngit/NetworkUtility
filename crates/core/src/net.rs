use std::{
    collections::HashMap,
    fmt,
    io::{self, ErrorKind},
    net::{Ipv4Addr, SocketAddrV4},
    str::FromStr,
    time::Duration,
};

use anyhow::{Result, bail};
use ipnet::Ipv4Net;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::{
    net::{TcpSocket, TcpStream, UdpSocket},
    process::Command,
    time::timeout,
};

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

/// Adresses MAC de cette machine, que sa propre table ARP ne contient pas.
pub(crate) async fn own_macs() -> HashMap<Ipv4Addr, Mac> {
    let list = tokio::task::spawn_blocking(netdev::get_interfaces).await;
    let mut found = HashMap::new();
    for interface in list.unwrap_or_default() {
        let mac = interface.mac_addr.map(|mac| Mac(mac.octets()));
        if let Some(mac) = mac.filter(|mac| mac.is_unicast()) {
            found.extend(interface.ipv4.iter().map(|net| (net.addr(), mac)));
        }
    }
    found
}

/// Adresse de cette machine sur le réseau de `range`. `None` s'il faut passer par un routeur :
/// le multicast et la table ARP n'y servent alors à rien.
pub fn local_address(range: &IpRange) -> Option<Ipv4Addr> {
    let list = interfaces().unwrap_or_default();
    list.iter().find(|i| range.overlaps(i.net)).map(|i| i.net.addr())
}

/// Socket UDP. Avec `local`, le multicast part par cette interface, même s'il y en a plusieurs.
pub(crate) fn udp_socket(local: Option<Ipv4Addr>) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    let address = SocketAddrV4::new(local.unwrap_or(Ipv4Addr::UNSPECIFIED), 0);
    socket.bind(&address.into())?;
    if let Some(local) = local {
        socket.set_multicast_if_v4(&local)?;
    }
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}

/// Commande système arrêtée avec sa tâche, et sans fenêtre de console sous Windows.
pub(crate) fn command(program: &str) -> Command {
    let mut command = Command::new(program);
    command.kill_on_drop(true);
    #[cfg(windows)]
    command.creation_flags(0x0800_0000);
    command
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

/// Suite d'adresses à scanner. S'écrit `192.168.1.0/24`, `192.168.1.10-192.168.1.50`,
/// `192.168.1.10-50` ou une adresse seule.
#[derive(Clone, Debug, PartialEq)]
pub struct IpRange {
    first: Ipv4Addr,
    last: Ipv4Addr,
    label: String,
}

impl IpRange {
    /// Calculé sans énumérer : une plage peut couvrir tout IPv4.
    pub fn count(&self) -> u64 {
        u64::from(self.last.to_bits()) - u64::from(self.first.to_bits()) + 1
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        (self.first..=self.last).contains(&ip)
    }

    pub fn addresses(&self) -> impl Iterator<Item = Ipv4Addr> {
        (self.first.to_bits()..=self.last.to_bits()).map(Ipv4Addr::from_bits)
    }

    /// Vrai si toute la plage tient dans un même bloc privé, local ou CGNAT.
    pub fn is_private(&self) -> bool {
        [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "127.0.0.0/8",
            "100.64.0.0/10",
        ]
        .iter()
        .map(|block| block.parse::<Ipv4Net>().expect("bloc valide"))
        .any(|block| block.contains(&self.first) && block.contains(&self.last))
    }

    /// Vrai si une partie de la plage est directement joignable par ce réseau.
    pub fn overlaps(&self, net: Ipv4Net) -> bool {
        self.first <= net.broadcast() && net.network() <= self.last
    }
}

impl From<Ipv4Net> for IpRange {
    fn from(net: Ipv4Net) -> Self {
        let net = net.trunc();
        let (mut first, mut last) = (net.network(), net.broadcast());
        // Les adresses de réseau et de diffusion ne désignent pas un équipement.
        if net.prefix_len() < 31 {
            first = Ipv4Addr::from_bits(first.to_bits() + 1);
            last = Ipv4Addr::from_bits(last.to_bits() - 1);
        }
        Self {
            first,
            last,
            label: net.to_string(),
        }
    }
}

impl From<Ipv4Addr> for IpRange {
    fn from(ip: Ipv4Addr) -> Self {
        Self {
            first: ip,
            last: ip,
            label: ip.to_string(),
        }
    }
}

impl fmt::Display for IpRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.label)
    }
}

impl FromStr for IpRange {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let text = text.trim();
        if let Ok(ip) = text.parse::<Ipv4Addr>() {
            return Ok(ip.into());
        }
        if let Ok(net) = text.parse::<Ipv4Net>() {
            return Ok(net.into());
        }
        let range = text.split_once('-').and_then(|(first, last)| {
            let first: Ipv4Addr = first.trim().parse().ok()?;
            let last = last.trim();
            let last = last.parse::<Ipv4Addr>().ok().or_else(|| {
                let [a, b, c, _] = first.octets();
                Some(Ipv4Addr::new(a, b, c, last.parse().ok()?))
            })?;
            Some((first, last))
        });
        match range {
            Some((first, last)) if first <= last => Ok(Self {
                first,
                last,
                label: format!("{first}-{last}"),
            }),
            Some(_) => bail!("plage inversée : « {text} »"),
            None => bail!("réseau ou plage invalide : « {text} » (exemples : 192.168.1.0/24, 192.168.1.10-50)"),
        }
    }
}

/// Table ARP du système. Vide si elle ne peut pas être lue.
pub async fn arp_table() -> HashMap<Ipv4Addr, Mac> {
    if cfg!(target_os = "linux") {
        return parse_arp(&std::fs::read_to_string("/proc/net/arp").unwrap_or_default());
    }
    let arg = if cfg!(windows) { "-a" } else { "-an" };
    match command("arp").arg(arg).output().await {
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

/// Connexion TCP. Windows insiste environ deux secondes quand un port est fermé, donc au-delà de
/// `limit` : le refus passerait pour un silence.
pub(crate) async fn connect(ip: Ipv4Addr, port: u16, limit: Duration) -> io::Result<TcpStream> {
    let socket = TcpSocket::new_v4()?;
    // Une seconde : premier renvoi du système, à conserver si l'attente est plus longue.
    #[cfg(windows)]
    if limit <= Duration::from_secs(1) {
        fail_fast(&socket);
    }
    match timeout(limit, socket.connect((ip, port).into())).await {
        Ok(result) => result,
        Err(_) => Err(ErrorKind::TimedOut.into()),
    }
}

/// Un seul essai de connexion. En cas d'échec du réglage, le scan est seulement plus lent.
#[cfg(windows)]
fn fail_fast(socket: &TcpSocket) {
    use std::{ffi::c_void, os::windows::io::AsRawSocket, ptr::null_mut};

    /// `TCP_INITIAL_RTO_PARAMETERS`
    #[repr(C)]
    struct InitialRto {
        rtt: u16,
        max_syn_retransmissions: u8,
    }
    const SIO_TCP_INITIAL_RTO: u32 = 0x9800_0011;

    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn WSAIoctl(
            socket: usize,
            code: u32,
            input: *const c_void,
            input_len: u32,
            output: *mut c_void,
            output_len: u32,
            returned: *mut u32,
            overlapped: *mut c_void,
            completion: *mut c_void,
        ) -> i32;
    }

    // TCP_INITIAL_RTO_UNSPECIFIED_RTT est 0xffff ; 0xfffe et 0xfe signifient « aucun renvoi ».
    let once = InitialRto {
        rtt: 0xfffe,
        max_syn_retransmissions: 0xfe,
    };
    let mut returned = 0;
    // SAFETY : la prise est ouverte, `once` et `returned` vivent pendant l'appel, qui est synchrone
    // faute de structure `overlapped`.
    unsafe {
        WSAIoctl(
            socket.as_raw_socket() as usize,
            SIO_TCP_INITIAL_RTO,
            (&raw const once).cast(),
            size_of::<InitialRto>() as u32,
            null_mut(),
            0,
            &mut returned,
            null_mut(),
            null_mut(),
        );
    }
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

    #[tokio::test]
    async fn a_closed_port_is_refused_in_time() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let limit = Duration::from_millis(500);
        assert!(connect(Ipv4Addr::LOCALHOST, port, limit).await.is_ok());
        drop(listener);
        let error = connect(Ipv4Addr::LOCALHOST, port, limit).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ConnectionRefused);
    }

    fn range(text: &str) -> IpRange {
        text.parse().unwrap()
    }

    #[test]
    fn ranges() {
        assert_eq!(range("192.168.1.7/24").to_string(), "192.168.1.0/24");
        assert_eq!(range("192.168.1.7/24").count(), 254);
        assert_eq!(range(" 10.0.0.1 ").count(), 1);
        assert_eq!(range("192.168.1.10-50").count(), 41);
        let wide = range("192.168.1.250 - 192.168.2.3");
        assert_eq!(wide.addresses().count(), 10);
        assert!(wide.contains("192.168.2.0".parse().unwrap()));
        assert!(!wide.contains("192.168.2.4".parse().unwrap()));
        assert_eq!(range("0.0.0.0-255.255.255.255").count(), 1 << 32);
        for bad in ["chez moi", "192.168.1.50-10", "192.168.1.10-300", "192.168.1.1-", "-5"] {
            assert!(bad.parse::<IpRange>().is_err(), "{bad}");
        }
    }

    #[test]
    fn private_ranges() {
        assert!(range("192.168.1.0/24").is_private());
        assert!(!range("8.8.8.0/24").is_private());
        assert!(!range("0.0.0.0/0").is_private());
        // Les deux bouts sont privés, pas ce qu'il y a entre.
        assert!(!range("10.0.0.1-192.168.1.1").is_private());
        assert!(range("192.168.1.200-192.168.2.5").overlaps("192.168.2.0/24".parse().unwrap()));
        assert!(!range("192.168.1.10-50").overlaps("192.168.2.0/24".parse().unwrap()));
    }
}
