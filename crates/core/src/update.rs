//! Recherche d'une version plus récente dans les releases GitHub. Rien n'est téléchargé ni installé.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use reqwest::{Client, StatusCode};
use serde::Deserialize;

const LATEST: &str = "https://api.github.com/repos/cclngit/NetworkUtility/releases/latest";
/// L'adresse ouverte est construite ici, jamais reprise de la réponse.
const RELEASES: &str = "https://github.com/cclngit/NetworkUtility/releases/tag";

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

pub async fn check() -> Result<Update> {
    let client = Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent("netutil")
        .build()?;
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
        url: format!("{RELEASES}/v{version}"),
        version,
    })
}

fn parse(text: &str) -> Option<(u32, u32, u32)> {
    let mut parts = text.trim_start_matches('v').split('.').map(|p| p.parse().ok());
    let version = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(version)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_versions_as_numbers() {
        assert_eq!(compare("0.1.9", "v0.1.9").unwrap(), Update::UpToDate);
        assert_eq!(compare("0.2.0", "v0.1.10").unwrap(), Update::UpToDate);
        assert!(
            matches!(compare("0.1.9", "v0.1.10").unwrap(), Update::Available { version, .. } if version == "0.1.10")
        );
        assert!(compare("0.1.0", "nightly").is_err());
    }
}
