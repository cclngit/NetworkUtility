use std::{fs, io::ErrorKind, path::PathBuf};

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
        let path = Self::path()?;
        match fs::read(&path) {
            Ok(bytes) => {
                serde_json::from_slice(&bytes).with_context(|| format!("paramètres illisibles : {}", path.display()))
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("lecture de {}", path.display())),
        }
    }

    pub fn save(&self) -> Result<()> {
        inventory::write_json(&Self::path()?, self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_fields_use_defaults() {
        let settings: Settings = serde_json::from_str(r#"{"appearance":"dark"}"#).unwrap();
        assert_eq!(settings.appearance, Appearance::Dark);
        assert_eq!(settings.timeout_ms, 500);
    }
}
