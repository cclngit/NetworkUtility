use std::{
    collections::{HashMap, HashSet},
    fs,
    io::ErrorKind,
    net::Ipv4Addr,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::device::{Device, DeviceKind, Key, Mac};
use crate::{hints::is_random_name, identify::precision, net::IpRange};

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

/// Réserve l'inventaire à ce processus jusqu'à la fermeture du fichier renvoyé. Le verrou est à
/// part, car l'inventaire lui-même est remplacé à chaque écriture.
fn lock(path: &Path) -> Result<fs::File> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let file = open_lock(path).with_context(|| format!("création de {}", path.display()))?;
    match file.lock() {
        // Certains partages réseau ne connaissent pas les verrous.
        Err(e) if e.kind() != ErrorKind::Unsupported => {
            Err(e).with_context(|| format!("verrouillage de {}", path.display()))
        }
        _ => Ok(file),
    }
}

fn open_lock(path: &Path) -> std::io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(false).open(path)
}

/// Vrai si deux noms d'hôte connus se contredisent, domaine mis à part.
fn other_name(old: &Device, new: &Device) -> bool {
    let short = |device: &Device| {
        let name = device.hostname.as_deref().filter(|name| !is_random_name(name))?;
        Some(name.split('.').next().unwrap_or(name).to_lowercase())
    };
    short(old).zip(short(new)).is_some_and(|(a, b)| a != b)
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

    /// Recharge le fichier, applique une modification et l'enregistre. L'interface et la ligne de
    /// commande peuvent le faire en même temps : chacune attend son tour.
    pub fn edit<T>(change: impl FnOnce(&mut Self) -> Result<T>) -> Result<(Self, T)> {
        let _lock = lock(&data_dir()?.join("inventory.lock"))?;
        let mut inventory = Self::load()?;
        let value = change(&mut inventory)?;
        inventory.save()?;
        Ok((inventory, value))
    }

    /// Intègre le scan de `range`. Les équipements connus qui n'y ont pas répondu sont gardés, mais
    /// hors ligne et en fin de liste ; un autre réseau n'est pas concerné.
    /// `tested` : ports vérifiés par ce scan. Les autres ports déjà connus sont conservés.
    pub fn record_scan(&mut self, range: &IpRange, found: Vec<Device>, tested: &[u16]) {
        let present: HashSet<Ipv4Addr> = found.iter().filter_map(|d| d.ip).collect();
        self.merge(found, tested);
        for device in &mut self.devices {
            if device.ip.is_some_and(|ip| range.contains(ip) && !present.contains(&ip)) {
                device.offline = true;
            }
        }
        self.sort();
    }

    fn sort(&mut self) {
        self.devices.sort_by_key(|d| (d.offline, d.ip.is_none(), d.ip));
    }

    /// L'adresse MAC identifie un équipement ; à défaut, son IP. Une MAC vue à
    /// plusieurs adresses (répéteur Wi-Fi, machine à plusieurs IP) n'identifie rien sans l'IP.
    fn merge(&mut self, found: Vec<Device>, tested: &[u16]) {
        let count = |devices: &[Device]| {
            let mut counts: HashMap<Mac, usize> = HashMap::new();
            for mac in devices.iter().filter_map(|d| d.mac) {
                *counts.entry(mac).or_default() += 1;
            }
            counts
        };
        let (known, seen) = (count(&self.devices), count(&found));
        let shared = |mac: Mac| {
            [&known, &seen]
                .iter()
                .any(|counts| counts.get(&mac).is_some_and(|n| *n > 1))
        };

        for new in found {
            let by_both = |d: &Device| d.mac.is_some() && d.mac == new.mac && d.ip == new.ip;
            let by_mac = |d: &Device| d.mac == new.mac && new.mac.is_some_and(|mac| !shared(mac));
            // Une fiche sans MAC dont le nom diffère est celle de l'ancien titulaire de l'adresse.
            let by_ip = |d: &Device| d.ip == new.ip && (new.mac.is_none() || (d.mac.is_none() && !other_name(d, &new)));
            let index = self
                .devices
                .iter()
                .position(by_both)
                .or_else(|| self.devices.iter().position(by_mac))
                .or_else(|| self.devices.iter().position(by_ip));

            // Une IP n'appartient qu'à un équipement : l'ancien titulaire la perd.
            for (i, old) in self.devices.iter_mut().enumerate() {
                if Some(i) != index && old.ip == new.ip {
                    old.ip = None;
                    old.offline = true;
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
                    old.offline = false;
                }
                None => self.devices.push(new),
            }
        }
        // Sans IP ni MAC, un équipement ne peut plus être retrouvé : ne garder que ce que
        // l'utilisateur a renseigné.
        self.devices
            .retain(|d| d.ip.is_some() || d.mac.is_some() || d.name.is_some() || d.hardware.is_some());
        self.sort();
    }

    /// Retrouve une fiche, même si son IP a changé ou si sa MAC a été découverte entre-temps.
    pub fn position(&self, key: &Key) -> Option<usize> {
        let exact = self.devices.iter().position(|d| d.key() == *key);
        exact.or_else(|| match key.mac {
            Some(_) => {
                let mut hits = (0..self.devices.len()).filter(|&i| self.devices[i].mac == key.mac);
                hits.next().filter(|_| hits.next().is_none())
            }
            None => self.devices.iter().position(|d| key.ip.is_some() && d.ip == key.ip),
        })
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
            offline: false,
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
    fn missing_devices_are_kept_offline_at_the_end() {
        let range = "10.0.0.0/24".parse().unwrap();
        let mut inv = Inventory::default();
        let other = device("192.168.1.2", None);
        inv.record_scan(
            &range,
            vec![device("10.0.0.2", Some(A)), device("10.0.0.3", Some(B)), other],
            &[],
        );
        assert!(inv.devices.iter().all(|d| !d.offline));
        inv.record_scan(&range, vec![device("10.0.0.3", Some(B))], &[]);
        let state = |inv: &Inventory| -> Vec<_> {
            let devices = inv.devices.iter();
            devices.map(|d| (d.ip.unwrap().to_string(), d.offline)).collect()
        };
        let expected = [("10.0.0.3", false), ("192.168.1.2", false), ("10.0.0.2", true)];
        assert_eq!(state(&inv), expected.map(|(ip, off)| (ip.to_owned(), off)));
        // De retour, à une autre adresse.
        inv.record_scan(
            &range,
            vec![device("10.0.0.9", Some(A)), device("10.0.0.3", Some(B))],
            &[],
        );
        assert!(inv.devices.iter().all(|d| !d.offline));
        assert_eq!(inv.devices.len(), 3);
    }

    #[test]
    fn devices_sharing_a_mac_are_all_kept() {
        let mut inv = Inventory::default();
        let scan = || vec![device("10.0.0.2", Some(A)), device("10.0.0.3", Some(A))];
        inv.merge(vec![device("10.0.0.2", Some(A))], &[]);
        inv.devices[0].name = Some("nas".into());
        for _ in 0..2 {
            inv.merge(scan(), &[]);
            assert_eq!(inv.devices.len(), 2);
            assert_eq!(inv.host("nas").unwrap(), "10.0.0.2");
        }
        // Un troisième appareil derrière le même répéteur n'hérite d'aucun nom.
        inv.merge(vec![device("10.0.0.4", Some(A))], &[]);
        assert_eq!(inv.devices.len(), 3);
        assert_eq!(inv.host("nas").unwrap(), "10.0.0.2");
        // Chaque fiche reste désignée sans ambiguïté.
        for i in 0..3 {
            assert_eq!(inv.position(&inv.devices[i].key()), Some(i));
        }
    }

    #[test]
    fn a_device_without_any_address_can_be_found_or_goes_away() {
        for name in [None, Some("nas".to_owned())] {
            let mut inv = Inventory::default();
            inv.merge(vec![device("10.0.0.2", Some(A)), device("10.0.0.3", None)], &[]);
            inv.devices[1].name = name.clone();
            // Le premier prend l'adresse du second.
            inv.merge(vec![device("10.0.0.3", Some(A))], &[]);
            assert_eq!(inv.devices.len(), 1 + usize::from(name.is_some()));
            for i in 0..inv.devices.len() {
                assert_eq!(inv.position(&inv.devices[i].key()), Some(i));
            }
        }
    }

    #[test]
    fn a_new_device_does_not_inherit_a_record_without_mac() {
        let named = |host: &str, mac| Device {
            hostname: Some(host.into()),
            ..device("10.0.0.2", mac)
        };
        let mut inv = Inventory::default();
        inv.merge(vec![named("portable", None)], &[]);
        inv.devices[0].name = Some("mon pc".into());
        // Même nom : c'est lui, avec sa MAC en plus.
        let mut same = inv.clone();
        same.merge(vec![named("Portable", Some(A))], &[]);
        assert_eq!(same.devices.len(), 1);
        assert_eq!(same.host("mon pc").unwrap(), "10.0.0.2");
        inv.merge(vec![named("imprimante", Some(B))], &[]);
        assert!(inv.host("mon pc").is_err());
        assert_eq!(inv.devices[0].name, None);
    }

    #[test]
    fn follows_a_selected_record() {
        let mut inv = Inventory::default();
        inv.merge(vec![device("10.0.0.2", None)], &[]);
        let before = inv.devices[0].key();
        inv.merge(vec![device("10.0.0.2", Some(A))], &[]);
        assert_eq!(inv.position(&before), Some(0));
        let before = inv.devices[0].key();
        inv.merge(vec![device("10.0.0.9", Some(A))], &[]);
        assert_eq!(inv.position(&before), Some(0));
    }

    #[test]
    fn only_one_writer_at_a_time() {
        let path = std::env::temp_dir().join(format!("netutil-test-{}.lock", std::process::id()));
        let first = lock(&path).unwrap();
        assert!(open_lock(&path).unwrap().try_lock().is_err());
        drop(first);
        drop(lock(&path).unwrap());
        fs::remove_file(&path).unwrap();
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
