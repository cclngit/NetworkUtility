use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::inventory;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Appearance {
    #[default]
    System,
    Light,
    Dark,
}

/// Préférences de l'interface graphique. Aucun mot de passe ni communauté n'y figure.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub appearance: Appearance,
    /// Délai par connexion lors d'un scan, en millisecondes.
    pub timeout_ms: u64,
    /// Ports ajoutés au catalogue lors du scan réseau.
    pub extra_ports: Vec<u16>,
    pub ssh_user: String,
    pub check_updates: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            appearance: Appearance::System,
            timeout_ms: 500,
            extra_ports: Vec::new(),
            ssh_user: String::new(),
            check_updates: false,
        }
    }
}

impl Settings {
    fn path() -> Result<PathBuf> {
        Ok(inventory::data_dir()?.join("settings.json"))
    }

    pub fn load() -> Result<Self> {
        Self::read(&Self::path()?)
    }

    fn read(path: &Path) -> Result<Self> {
        match fs::read(path) {
            Ok(bytes) => {
                serde_json::from_slice(&bytes).with_context(|| format!("paramètres illisibles : {}", path.display()))
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("lecture de {}", path.display())),
        }
    }

    pub fn save(&self) -> Result<()> {
        self.write(&Self::path()?)
    }

    /// Un fichier illisible est mis de côté, pour ne pas perdre ce qu'il contenait.
    fn write(&self, path: &Path) -> Result<()> {
        if Self::read(path).is_err() {
            let aside = path.with_extension("illisible.json");
            fs::rename(path, &aside).with_context(|| format!("copie vers {}", aside.display()))?;
        }
        inventory::write_json(path, self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_an_unreadable_file_aside() {
        let dir = std::env::temp_dir().join(format!("netutil-settings-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.json");
        fs::write(&path, "{ abîmé").unwrap();
        for _ in 0..2 {
            Settings::default().write(&path).unwrap();
            assert_eq!(Settings::read(&path).unwrap(), Settings::default());
            let aside = fs::read_to_string(dir.join("settings.illisible.json")).unwrap();
            assert_eq!(aside, "{ abîmé");
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_fields_use_defaults() {
        let settings: Settings = serde_json::from_str(r#"{"appearance":"dark"}"#).unwrap();
        assert_eq!(settings.appearance, Appearance::Dark);
        assert_eq!(settings.timeout_ms, 500);
    }
}
