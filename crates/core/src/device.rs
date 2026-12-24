use std::{fmt, net::Ipv4Addr, str::FromStr};

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

/// Adresse MAC. Accepte `aa:bb:…`, `aa-bb-…` et les octets à un chiffre de macOS (`0:1b:…`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Mac(pub [u8; 6]);

impl Mac {
    /// Faux pour les adresses nulles, de diffusion ou multicast.
    pub fn is_unicast(self) -> bool {
        self.0 != [0; 6] && self.0[0] & 1 == 0
    }

    /// Adresse attribuée localement, typiquement aléatoire (téléphones, machines virtuelles).
    pub fn is_local(self) -> bool {
        self.0[0] & 2 != 0
    }

    pub fn vendor(self) -> Option<&'static str> {
        if self.is_local() {
            return None;
        }
        oui_data::lookup(&self.to_string()).map(|r| r.organization())
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

impl FromStr for Mac {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let parts: Vec<&str> = s.split([':', '-']).collect();
        if parts.len() != 6 {
            bail!("adresse MAC invalide : {s}");
        }
        let mut mac = [0; 6];
        for (byte, part) in mac.iter_mut().zip(parts) {
            if part.is_empty() || part.len() > 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!("adresse MAC invalide : {s}");
            }
            *byte = u8::from_str_radix(part, 16)?;
        }
        Ok(Mac(mac))
    }
}

impl TryFrom<String> for Mac {
    type Error = anyhow::Error;
    fn try_from(s: String) -> Result<Self> {
        s.parse()
    }
}

impl From<Mac> for String {
    fn from(mac: Mac) -> Self {
        mac.to_string()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    Network,
    Computer,
    Iot,
    Printer,
    #[default]
    Unknown,
}

impl DeviceKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Network => "Réseau",
            Self::Computer => "Ordinateur",
            Self::Iot => "IoT",
            Self::Printer => "Imprimante",
            Self::Unknown => "Inconnu",
        }
    }

    /// Estimation à partir des ports ouverts et du fabricant ; ce n'est qu'un indice.
    pub fn guess(ports: &[u16], vendor: Option<&str>) -> Self {
        let has = |list: &[u16]| list.iter().any(|p| ports.contains(p));
        let vendor = vendor.unwrap_or_default().to_lowercase();
        let made_by = |list: &[&str]| list.iter().any(|v| vendor.contains(v));

        if has(&[515])
            || (has(&[9100]) && !has(&[22]))
            || made_by(&["brother", "epson", "canon", "lexmark", "kyocera", "xerox"])
        {
            Self::Printer
        } else if has(&[8291, 8728])
            || made_by(&[
                "cisco",
                "mikrotik",
                "routerboard",
                "ubiquiti",
                "juniper",
                "aruba",
                "fortinet",
                "netgear",
                "tp-link",
                "zyxel",
                "ruckus",
                "d-link",
                "avm ",
                "sagemcom",
                "arcadyan",
            ])
        {
            Self::Network
        } else if has(&[554, 1883, 8008])
            || made_by(&[
                "espressif",
                "tuya",
                "shelly",
                "allterco",
                "signify",
                "philips lighting",
                "sonos",
                "hikvision",
                "dahua",
                "axis comm",
                "nest labs",
                "ring llc",
                "roku",
            ])
        {
            Self::Iot
        } else if has(&[22, 139, 445, 548, 3389, 5900, 62078]) || made_by(&["raspberry pi"]) {
            Self::Computer
        } else {
            Self::Unknown
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Device {
    /// `None` quand l'adresse connue a depuis été reprise par un autre équipement.
    pub ip: Option<Ipv4Addr>,
    pub mac: Option<Mac>,
    pub hostname: Option<String>,
    /// Nom choisi par l'utilisateur.
    pub name: Option<String>,
    pub vendor: Option<String>,
    pub kind: DeviceKind,
    /// Modèle ou rôle reconnu (« Proxmox VE », « Raspberry Pi »…).
    #[serde(default)]
    pub model: Option<String>,
    /// Indice sur lequel repose `model`.
    #[serde(default)]
    pub clue: Option<String>,
    pub ports: Vec<u16>,
    /// Logiciels reconnus (« Ollama », « Jellyfin »…).
    #[serde(default)]
    pub services: Vec<String>,
    /// Secondes Unix.
    pub last_seen: u64,
}

impl Device {
    pub fn label(&self) -> String {
        self.name
            .clone()
            .or_else(|| self.hostname.clone())
            .or_else(|| self.ip.map(|ip| ip.to_string()))
            .or_else(|| self.mac.map(|mac| mac.to_string()))
            .unwrap_or_else(|| "?".into())
    }

    /// Modèle reconnu, sinon grande catégorie.
    pub fn type_label(&self) -> &str {
        self.model.as_deref().unwrap_or(self.kind.label())
    }

    pub fn ports_text(&self) -> String {
        let ports: Vec<_> = self.ports.iter().map(u16::to_string).collect();
        ports.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_formats() {
        let mac: Mac = "0:1b:2C:3:4:5".parse().unwrap();
        assert_eq!(mac.to_string(), "00:1b:2c:03:04:05");
        assert_eq!("00-1B-2C-03-04-05".parse::<Mac>().unwrap(), mac);
        for bad in [
            "",
            "00:11:22:33:44",
            "00:11:22:33:44:gg",
            "00:11:22:33:44:555",
            "+1:0:0:0:0:0",
        ] {
            assert!(bad.parse::<Mac>().is_err(), "{bad}");
        }
    }

    #[test]
    fn vendor_lookup() {
        assert!(
            "b8:27:eb:00:00:01"
                .parse::<Mac>()
                .unwrap()
                .vendor()
                .unwrap()
                .contains("Raspberry")
        );
        assert_eq!("02:27:eb:00:00:01".parse::<Mac>().unwrap().vendor(), None);
    }

    #[test]
    fn kinds() {
        assert_eq!(DeviceKind::guess(&[80, 9100], None), DeviceKind::Printer);
        assert_eq!(
            DeviceKind::guess(&[22, 80], Some("Cisco Systems, Inc")),
            DeviceKind::Network
        );
        assert_eq!(DeviceKind::guess(&[554], None), DeviceKind::Iot);
        assert_eq!(DeviceKind::guess(&[22], None), DeviceKind::Computer);
        assert_eq!(DeviceKind::guess(&[], None), DeviceKind::Unknown);
    }
}
