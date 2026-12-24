use std::net::Ipv4Addr;

use anyhow::{Result, bail};
use tokio::net::UdpSocket;

use crate::{device::Mac, net};

fn magic_packet(mac: Mac) -> Vec<u8> {
    let mut packet = vec![0xff; 6];
    packet.extend(mac.0.repeat(16));
    packet
}

/// Diffuse le paquet magique sur chaque réseau local. Le protocole n'a pas d'accusé de réception.
pub async fn wake(mac: Mac) -> Result<()> {
    let mut targets: Vec<Ipv4Addr> = net::interfaces()?.iter().map(|i| i.net.broadcast()).collect();
    targets.push(Ipv4Addr::BROADCAST);
    send(mac, &targets, 9).await
}

async fn send(mac: Mac, targets: &[Ipv4Addr], port: u16) -> Result<()> {
    let socket = UdpSocket::bind("0.0.0.0:0").await?;
    socket.set_broadcast(true)?;
    let packet = magic_packet(mac);
    let mut last_error = None;
    let mut sent = false;
    for target in targets {
        match socket.send_to(&packet, (*target, port)).await {
            Ok(_) => sent = true,
            Err(e) => last_error = Some(e),
        }
    }
    match (sent, last_error) {
        (false, Some(e)) => bail!("envoi du paquet Wake-on-LAN impossible : {e}"),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sends_a_valid_magic_packet() {
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mac: Mac = "00:11:22:33:44:55".parse().unwrap();
        send(mac, &[Ipv4Addr::LOCALHOST], receiver.local_addr().unwrap().port())
            .await
            .unwrap();
        let mut buf = [0; 200];
        let n = receiver.recv(&mut buf).await.unwrap();
        assert_eq!(n, 102);
        assert_eq!(buf[..6], [0xff; 6]);
        assert!(buf[6..n].chunks(6).all(|c| c == mac.0));
    }
}
