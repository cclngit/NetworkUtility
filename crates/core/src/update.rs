//! Recherche, vérification et installation d'une version plus récente, depuis les releases GitHub.
//!
//! Chaque release contient `SHA256SUMS.txt` et sa signature Ed25519. Seul le workflow de release
//! détient la clé privée : un fichier modifié, même sur GitHub, est refusé. Le nom des fichiers
//! contient le numéro de version, donc une ancienne release ne peut pas passer pour une nouvelle.

use std::{
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use aws_lc_rs::{
    digest::{self, SHA256},
    signature::{ED25519, UnparsedPublicKey},
};
use reqwest::{Client, ClientBuilder, StatusCode};
use serde::Deserialize;
use tokio::{fs, io::AsyncWriteExt, sync::mpsc::UnboundedSender};

use crate::{inventory, net};

const LATEST: &str = "https://api.github.com/repos/cclngit/NetworkUtility/releases/latest";
/// Les adresses sont construites ici, jamais reprises de la réponse.
const RELEASES: &str = "https://github.com/cclngit/NetworkUtility/releases";
const SUMS: &str = "SHA256SUMS.txt";
/// Clé publique au format DER ; les 32 derniers octets sont la clé elle-même.
const PUBLIC_KEY: &[u8; 44] = include_bytes!("../update-key.der");
const MAX_INSTALLER: u64 = 500 * 1024 * 1024;

pub const CURRENT: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Debug, PartialEq)]
pub enum Update {
    UpToDate,
    /// Aucune release n'a encore été publiée.
    NoRelease,
    Available {
        version: String,
        url: String,
    },
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
}

fn client() -> ClientBuilder {
    Client::builder().https_only(true).user_agent("netutil")
}

pub async fn check() -> Result<Update> {
    let client = client().timeout(Duration::from_secs(15)).build()?;
    let response = client.get(LATEST).send().await.context("GitHub est injoignable")?;
    match response.status() {
        StatusCode::NOT_FOUND => return Ok(Update::NoRelease),
        StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS => {
            bail!("GitHub limite les demandes ; réessayez dans une heure")
        }
        _ => {}
    }
    let text = response.error_for_status()?.text().await?;
    let release: Release = serde_json::from_str(&text).context("réponse inattendue de GitHub")?;
    compare(CURRENT, &release.tag_name)
}

fn compare(current: &str, tag: &str) -> Result<Update> {
    let latest = parse(tag).with_context(|| format!("numéro de version inattendu : {tag}"))?;
    let current = parse(current).context("version actuelle invalide")?;
    if latest <= current {
        return Ok(Update::UpToDate);
    }
    let version = format!("{}.{}.{}", latest.0, latest.1, latest.2);
    Ok(Update::Available {
        url: format!("{RELEASES}/tag/v{version}"),
        version,
    })
}

fn parse(text: &str) -> Option<(u32, u32, u32)> {
    let mut parts = text.trim_start_matches('v').split('.').map(|p| p.parse().ok());
    let version = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(version)
}

/// Format d'installateur adapté à ce système.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Installer {
    Windows,
    Macos,
    Deb,
    Rpm,
}

impl Installer {
    /// Nom du fichier dans la release ; doit suivre `scripts/package.sh`.
    fn file_name(self, version: &str, arch: &str) -> Option<String> {
        let arch = match arch {
            "x86_64" => "x64",
            "aarch64" => "arm64",
            _ => return None,
        };
        Some(match self {
            Self::Windows => format!("netutil-{version}-windows-{arch}-setup.exe"),
            Self::Macos => format!("netutil-{version}-macos-universal.pkg"),
            Self::Deb => format!("netutil-{version}-linux-{arch}.deb"),
            Self::Rpm => format!("netutil-{version}-linux-{arch}.rpm"),
        })
    }
}

/// Installateur utilisable ici. Sous Linux, seulement si ce programme vient d'un paquet : mettre à
/// jour une copie issue d'une archive créerait une seconde installation.
pub async fn installer() -> Option<Installer> {
    match std::env::consts::OS {
        "windows" => Some(Installer::Windows),
        "macos" => Some(Installer::Macos),
        "linux" => {
            let program = std::env::current_exe().ok()?;
            for (tool, option, installer) in [("dpkg-query", "-S", Installer::Deb), ("rpm", "-qf", Installer::Rpm)] {
                let mut command = net::command(tool);
                command.arg(option).arg(&program).stdin(Stdio::null());
                if command.output().await.is_ok_and(|out| out.status.success()) {
                    return Some(installer);
                }
            }
            None
        }
        _ => None,
    }
}

/// Télécharge l'installateur de `version` et vérifie qu'il est signé. `progress` reçoit un
/// pourcentage ; 100 signifie que le fichier est vérifié.
pub async fn download(installer: Installer, version: &str, progress: UnboundedSender<u8>) -> Result<PathBuf> {
    let name = installer
        .file_name(version, std::env::consts::ARCH)
        .context("aucun installateur pour ce processeur")?;
    let client = client()
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(Duration::from_secs(30))
        .build()?;
    let get = async |file: &str| -> Result<reqwest::Response> {
        let response = client
            .get(format!("{RELEASES}/download/v{version}/{file}"))
            .send()
            .await;
        let response = response.context("GitHub est injoignable")?;
        response
            .error_for_status()
            .with_context(|| format!("{file} est introuvable dans la version {version}"))
    };
    let sums = small(get(SUMS).await?).await?;
    let signature = small(get(&format!("{SUMS}.sig")).await?).await?;
    let expected = signed_hash(&PUBLIC_KEY[12..], &sums, &signature, &name)?;

    // Dossier personnel, vidé des versions précédentes : aucun autre compte ne peut y écrire.
    let dir = inventory::data_dir()?.join("updates");
    fs::remove_dir_all(&dir).await.ok();
    fs::create_dir_all(&dir).await?;
    let partial = dir.join("telechargement.part");
    let mut file = fs::File::create(&partial).await?;
    let mut response = get(&name).await?;
    let total = response.content_length().unwrap_or(0).max(1);
    let (mut hash, mut size) = (digest::Context::new(&SHA256), 0);
    while let Some(chunk) = response.chunk().await.context("téléchargement interrompu")? {
        size += chunk.len() as u64;
        if size > MAX_INSTALLER {
            bail!("installateur trop volumineux");
        }
        hash.update(&chunk);
        file.write_all(&chunk).await?;
        progress.send((size * 100 / total).min(99) as u8).ok();
    }
    file.sync_all().await?;
    drop(file);
    if hash.finish().as_ref() != expected {
        fs::remove_file(&partial).await.ok();
        bail!("le fichier téléchargé ne correspond pas à la version signée ; rien n'a été installé");
    }
    let path = dir.join(name);
    fs::rename(&partial, &path).await?;
    progress.send(100).ok();
    Ok(path)
}

/// Lit une petite réponse, sans faire confiance à la taille annoncée.
async fn small(mut response: reqwest::Response) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        bytes.extend_from_slice(&chunk);
        if bytes.len() > 64 * 1024 {
            bail!("réponse inattendue de GitHub");
        }
    }
    Ok(bytes)
}

/// Empreinte attendue de `name`, lue dans la liste `sums` une fois sa signature vérifiée.
fn signed_hash(key: &[u8], sums: &[u8], signature: &[u8], name: &str) -> Result<Vec<u8>> {
    UnparsedPublicKey::new(&ED25519, key)
        .verify(sums, signature)
        .map_err(|_| anyhow::anyhow!("signature invalide ; rien n'a été installé"))?;
    let hex = std::str::from_utf8(sums)?
        .lines()
        .filter_map(|line| line.split_once("  "))
        .find(|(_, file)| *file == name)
        .map(|(hex, _)| hex)
        .with_context(|| format!("{name} est absent de la liste signée"))?;
    let byte = |pair: &[u8]| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok();
    hex.as_bytes()
        .chunks(2)
        .map(byte)
        .collect::<Option<Vec<u8>>>()
        .filter(|hash| hash.len() == 32)
        .context("empreinte illisible dans la liste signée")
}

/// Installe un fichier obtenu par [`download`]. L'application doit ensuite se fermer.
pub async fn install(installer: Installer, file: &Path) -> Result<()> {
    match installer {
        // L'installateur attend la fermeture de l'application, puis la relance.
        Installer::Windows => {
            std::process::Command::new(file)
                .args(["/SILENT", "/NORESTART", "/UPDATE=1"])
                .spawn()
                .context("lancement de l'installateur")?;
        }
        // Le programme d'installation d'Apple guide l'utilisateur.
        Installer::Macos => {
            let status = net::command("open").arg(file).status().await?;
            if !status.success() {
                bail!("impossible d'ouvrir {}", file.display());
            }
        }
        Installer::Deb | Installer::Rpm => {
            let mut command = net::command("pkexec");
            match installer {
                Installer::Deb => command.args(["apt-get", "install", "-y"]),
                // La signature vient d'être vérifiée ; rpm, lui, ne connaît pas notre clé.
                _ => command.args(["rpm", "-U", "--nosignature"]),
            };
            let out = command.arg(file).stdin(Stdio::null()).output().await;
            let out = out.context("« pkexec » est nécessaire pour installer le paquet")?;
            match out.status.code() {
                Some(0) => {}
                Some(126) => bail!("installation annulée"),
                _ => bail!("{}", String::from_utf8_lossy(&out.stderr).trim()),
            }
            std::process::Command::new("/usr/bin/netutil-gui")
                .spawn()
                .context("version installée, mais impossible de la relancer")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

    #[test]
    fn compares_versions_as_numbers() {
        assert_eq!(compare("0.1.9", "v0.1.9").unwrap(), Update::UpToDate);
        assert_eq!(compare("0.2.0", "v0.1.10").unwrap(), Update::UpToDate);
        assert!(
            matches!(compare("0.1.9", "v0.1.10").unwrap(), Update::Available { version, .. } if version == "0.1.10")
        );
        assert!(compare("0.1.0", "nightly").is_err());
    }

    #[test]
    fn accepts_only_files_signed_by_the_project() {
        let ours = Ed25519KeyPair::generate().unwrap();
        let key = ours.public_key().as_ref();
        let name = Installer::Windows.file_name("1.2.3", "x86_64").unwrap();
        let sums = format!("{}  {name}\n{}  autre.deb\n", "ab".repeat(32), "cd".repeat(32));
        let signature = ours.sign(sums.as_bytes());
        let read = |sums: &str, name: &str| signed_hash(key, sums.as_bytes(), signature.as_ref(), name);

        assert_eq!(read(&sums, &name).unwrap(), [0xab; 32]);
        assert!(read(&sums.replace("ab", "ba"), &name).is_err());
        // Une ancienne liste, bien signée, ne contient pas la version attendue.
        let next = Installer::Windows.file_name("1.2.4", "x86_64").unwrap();
        assert!(read(&sums, &next).is_err());
        // Signée par quelqu'un d'autre.
        let project = &PUBLIC_KEY[12..];
        assert!(signed_hash(project, sums.as_bytes(), signature.as_ref(), &name).is_err());
        assert!(signed_hash(key, sums.as_bytes(), b"", &name).is_err());

        let broken = "zz  a\n";
        assert!(signed_hash(key, broken.as_bytes(), ours.sign(broken.as_bytes()).as_ref(), "a").is_err());
    }

    #[test]
    fn the_public_key_is_ed25519() {
        // En-tête DER d'une clé Ed25519.
        assert_eq!(PUBLIC_KEY[..12], [0x30, 42, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 3, 33, 0]);
    }
}
