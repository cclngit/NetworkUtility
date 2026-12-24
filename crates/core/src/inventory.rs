use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::device::{Device, DeviceKind, Mac};
use crate::{hints::is_random_name, identify::precision};

/// Équipements connus, conservés en JSON dans le dossier de données de l'utilisateur
/// (ou dans `NETUTIL_DATA_DIR`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Inventory {
    pub devices: Vec<Device>,
}

pub(crate) fn data_dir() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("NETUTIL_DATA_DIR") {
        return Ok(PathBuf::from(dir));
    }
    let dirs = directories::ProjectDirs::from("", "", "netutil").context("dossier personnel introuvable")?;
    Ok(dirs.data_dir().to_owned())
}

/// Écriture puis renommage : une interruption ne laisse pas un fichier tronqué.
pub(crate) fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let temp = path.with_extension(format!("{}.tmp", std::process::id()));
    fs::write(&temp, serde_json::to_vec_pretty(value)?)?;
    fs::rename(&temp, path).with_context(|| format!("écriture de {}", path.display()))
}

impl Inventory {
    pub fn path() -> Result<PathBuf> {
        Ok(data_dir()?.join("inventory.json"))
    }

    /// Un fichier illisible est une erreur, pour ne jamais l'écraser par un inventaire vide.
    pub fn load() -> Result<Self> {
        let path = Self::path()?;
        match fs::read(&path) {
            Ok(bytes) => {
                serde_json::from_slice(&bytes).with_context(|| format!("inventaire illisible : {}", path.display()))
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("lecture de {}", path.display())),
        }
    }

    pub fn save(&self) -> Result<()> {
        write_json(&Self::path()?, self)
    }

    /// Recharge le fichier, applique une modification et l'enregistre.
    pub fn edit<T>(change: impl FnOnce(&mut Self) -> Result<T>) -> Result<(Self, T)> {
        let mut inventory = Self::load()?;
        let value = change(&mut inventory)?;
        inventory.save()?;
        Ok((inventory, value))
    }

    /// Intègre un scan. L'adresse MAC identifie un équipement ; à défaut, son IP.
    /// `tested` : ports vérifiés par ce scan. Les autres ports déjà connus sont conservés.
    pub fn merge(&mut self, found: Vec<Device>, tested: &[u16]) {
        for new in found {
            let by_mac = |d: &Device| d.mac.is_some() && d.mac == new.mac;
            let by_ip = |d: &Device| d.ip == new.ip && (d.mac.is_none() || new.mac.is_none());
            let index = self
                .devices
                .iter()
                .position(by_mac)
                .or_else(|| self.devices.iter().position(by_ip));

            // Une IP n'appartient qu'à un équipement : l'ancien titulaire la perd.
            for (i, old) in self.devices.iter_mut().enumerate() {
                if Some(i) != index && old.ip == new.ip {
                    old.ip = None;
                }
            }
            match index {
                Some(i) => {
                    let old = &mut self.devices[i];
                    old.ip = new.ip;
                    old.mac = new.mac.or(old.mac);
                    // Un nom tiré au sort ne remplace pas un vrai nom.
                    let random = new.hostname.as_deref().is_some_and(is_random_name);
                    if !random || old.hostname.is_none() {
                        old.hostname = new.hostname.or(old.hostname.take());
                    }
                    old.vendor = new.vendor.or(old.vendor.take());
                    // Un téléphone en veille se tait : ne pas remplacer ce qu'il a dit de lui
                    // auparavant par une étiquette plus vague.
                    let (known, seen) = (precision(old.model.as_deref()), precision(new.model.as_deref()));
                    if new.model.is_some() && seen >= known {
                        (old.model, old.clue, old.kind) = (new.model, new.clue, new.kind);
                    } else if old.model.is_none() && new.kind != DeviceKind::Unknown {
                        old.kind = new.kind;
                    }
                    old.ports.retain(|port| !tested.contains(port));
                    old.ports.extend(new.ports);
                    old.ports.sort_unstable();
                    old.ports.dedup();
                    old.endpoints.retain(|e| !tested.contains(&e.port));
                    old.endpoints.extend(new.endpoints);
                    old.endpoints.sort_by_key(|e| e.port);
                    old.endpoints.dedup_by_key(|e| e.port);
                    old.last_seen = new.last_seen;
                }
                None => self.devices.push(new),
            }
        }
        self.devices.sort_by_key(|d| (d.ip.is_none(), d.ip));
    }

    /// Cherche par nom, nom d'hôte, IP ou MAC. Un nom ambigu est une erreur.
    pub fn find(&self, target: &str) -> Result<Option<usize>> {
        let mac = target.parse::<Mac>().ok();
        let same = |text: &Option<String>| text.as_deref().is_some_and(|t| t.eq_ignore_ascii_case(target));
        let hits: Vec<usize> = (0..self.devices.len())
            .filter(|&i| {
                let d = &self.devices[i];
                same(&d.name)
                    || same(&d.hostname)
                    || (mac.is_some() && d.mac == mac)
                    || d.ip.is_some_and(|ip| ip.to_string() == target)
            })
            .collect();
        match hits[..] {
            [] => Ok(None),
            [i] => Ok(Some(i)),
            _ => bail!("« {target} » désigne plusieurs équipements ; utilisez l'IP ou la MAC"),
        }
    }

    /// Adresse à contacter : celle de l'inventaire si la cible y figure, sinon la cible telle quelle.
    pub fn host(&self, target: &str) -> Result<String> {
        match self.find(target)? {
            Some(i) => match self.devices[i].ip {
                Some(ip) => Ok(ip.to_string()),
                None => bail!("l'adresse actuelle de « {target} » est inconnue ; relancez un scan"),
            },
            None => Ok(target.to_owned()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(ip: &str, mac: Option<&str>) -> Device {
        Device {
            ip: Some(ip.parse().unwrap()),
            mac: mac.map(|m| m.parse().unwrap()),
            hostname: None,
            name: None,
            vendor: None,
            kind: DeviceKind::Unknown,
            model: None,
            clue: None,
            ports: vec![],
            endpoints: vec![],
            hardware: None,
            last_seen: 1,
        }
    }
    const A: &str = "00:00:00:00:00:0a";
    const B: &str = "00:00:00:00:00:0b";

    #[test]
    fn follows_a_device_that_changes_ip() {
        let mut inv = Inventory::default();
        inv.merge(vec![device("10.0.0.2", Some(A))], &[]);
        inv.devices[0].name = Some("nas".into());
        inv.merge(vec![device("10.0.0.9", Some(A))], &[]);
        assert_eq!(inv.devices.len(), 1);
        assert_eq!(inv.host("NAS").unwrap(), "10.0.0.9");
    }

    #[test]
    fn reused_ip_never_points_to_the_old_device() {
        let mut inv = Inventory::default();
        inv.merge(vec![device("10.0.0.2", Some(A))], &[]);
        inv.devices[0].name = Some("nas".into());
        inv.merge(vec![device("10.0.0.2", Some(B))], &[]);
        assert_eq!(inv.devices.len(), 2);
        assert!(inv.host("nas").is_err());
        assert_eq!(inv.host("10.0.0.2").unwrap(), "10.0.0.2");
    }

    #[test]
    fn a_guess_never_replaces_a_known_model() {
        let seen = |model: &str| Device {
            model: Some(model.into()),
            ..device("10.0.0.2", Some(A))
        };
        let mut inv = Inventory::default();
        inv.merge(vec![seen("Smartphone ou tablette (probable)")], &[]);
        inv.merge(vec![seen("iPhone 15")], &[]);
        // L'iPhone dort pendant le scan suivant.
        inv.merge(vec![seen("Smartphone ou tablette (probable)")], &[]);
        assert_eq!(inv.devices[0].model.as_deref(), Some("iPhone 15"));
    }

    #[test]
    fn a_random_name_never_replaces_a_real_one() {
        let seen = |name: &str, model: &str| Device {
            hostname: Some(name.into()),
            model: Some(model.into()),
            ..device("10.0.0.2", Some(A))
        };
        let mut inv = Inventory::default();
        inv.merge(vec![seen("Android_AB12CD34", "Tablette Android")], &[]);
        inv.merge(vec![seen("galaxy-tab-s7", "Samsung Galaxy Tab S7")], &[]);
        inv.merge(vec![seen("Android_EF56AB78", "Tablette Android")], &[]);
        let known = &inv.devices[0];
        assert_eq!(known.hostname.as_deref(), Some("galaxy-tab-s7"));
        assert_eq!(known.model.as_deref(), Some("Samsung Galaxy Tab S7"));
    }

    #[test]
    fn keeps_mac_when_a_scan_cannot_see_it() {
        let mut inv = Inventory::default();
        inv.merge(vec![device("10.0.0.2", Some(A))], &[]);
        inv.merge(vec![device("10.0.0.2", None)], &[]);
        assert_eq!(inv.devices.len(), 1);
        assert!(inv.devices[0].mac.is_some());
    }

    #[test]
    fn ambiguous_names_are_refused() {
        let mut inv = Inventory::default();
        inv.merge(vec![device("10.0.0.2", Some(A)), device("10.0.0.3", Some(B))], &[]);
        inv.devices.iter_mut().for_each(|d| d.name = Some("x".into()));
        assert!(inv.find("x").is_err());
        assert_eq!(inv.host("autre.local").unwrap(), "autre.local");
    }

    #[test]
    fn a_network_scan_only_updates_the_ports_it_tested() {
        let with_ports = |ports: &[u16]| Device {
            ports: ports.to_vec(),
            ..device("10.0.0.2", Some(A))
        };
        let mut inv = Inventory::default();
        inv.merge(vec![with_ports(&[22, 80, 12345])], &[]);
        inv.merge(vec![with_ports(&[22])], &[22, 80]);
        assert_eq!(inv.devices[0].ports, [22, 12345]);
    }
}
