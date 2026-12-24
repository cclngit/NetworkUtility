//! S'appuie sur le client OpenSSH du système (présent sur macOS, Linux et Windows 10+) :
//! clés, agent, `~/.ssh/config` et `known_hosts` de l'utilisateur s'appliquent tels quels.

use std::{process::Stdio, time::Duration};

use anyhow::{Context, Result, bail};
use tokio::{process::Command, time::timeout};

#[derive(Clone, Debug, Default)]
pub struct SshTarget {
    pub host: String,
    pub user: Option<String>,
    pub port: Option<u16>,
}

impl SshTarget {
    /// Arguments communs. `--` et les contrôles empêchent un nom d'hôte de devenir une option.
    fn args(&self) -> Result<Vec<String>> {
        let mut args = vec!["-o".into(), "ConnectTimeout=8".into()];
        if let Some(port) = self.port {
            args.extend(["-p".into(), port.to_string()]);
        }
        if let Some(user) = self.user.as_deref().filter(|u| !u.is_empty()) {
            check(user, "utilisateur")?;
            args.extend(["-l".into(), user.into()]);
        }
        check(&self.host, "hôte")?;
        args.extend(["--".into(), self.host.clone()]);
        Ok(args)
    }
}

fn check(text: &str, what: &str) -> Result<()> {
    if text.is_empty() || text.starts_with('-') || text.contains(|c: char| c.is_whitespace() || c.is_control()) {
        bail!("{what} SSH invalide : « {text} »");
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct SshOutput {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// Exécute une commande sans interaction : l'authentification passe par clé ou agent.
pub async fn run(target: &SshTarget, command: &str, limit: Duration) -> Result<SshOutput> {
    let child = Command::new("ssh")
        .args(["-o", "BatchMode=yes"])
        .args(target.args()?)
        .arg(command)
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output();
    let out = timeout(limit, child)
        .await
        .map_err(|_| anyhow::anyhow!("pas de fin de commande SSH après {} s", limit.as_secs()))?
        .context("impossible de lancer le client « ssh » du système")?;
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    // 255 est le code réservé par ssh à ses propres erreurs.
    if out.status.code() == Some(255) {
        let hint = if stderr.contains("Host key verification failed") {
            "\nClé d'hôte inconnue ou modifiée : ouvrez d'abord une session dans un terminal pour la vérifier."
        } else if stderr.contains("Permission denied") {
            "\nAucune clé acceptée : configurez une clé SSH, ou ouvrez une session dans un terminal."
        } else {
            ""
        };
        bail!("{}{hint}", stderr.trim());
    }
    Ok(SshOutput {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr,
    })
}

/// Session reliée au terminal courant (mot de passe et vérification de clé possibles).
pub async fn interactive(target: &SshTarget, command: Option<&str>) -> Result<Option<i32>> {
    let status = Command::new("ssh")
        .args(target.args()?)
        .args(command)
        .status()
        .await
        .context("impossible de lancer le client « ssh » du système")?;
    Ok(status.code())
}

/// Commandes qui affichent la configuration complète, par famille d'équipements.
pub const BACKUP_COMMANDS: &[(&str, &str)] = &[
    ("cisco", "show running-config"),
    ("mikrotik", "/export"),
    ("junos", "show configuration | display set | no-more"),
    ("openwrt", "uci export"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_option_injection() {
        let target = |host: &str, user: Option<&str>| SshTarget {
            host: host.into(),
            user: user.map(Into::into),
            port: Some(2222),
        };
        assert!(target("-oProxyCommand=x", None).args().is_err());
        assert!(target("h", Some("-x")).args().is_err());
        assert!(target("", None).args().is_err());
        let args = target("10.0.0.1", Some("admin")).args().unwrap();
        assert_eq!(args[2..], ["-p", "2222", "-l", "admin", "--", "10.0.0.1"]);
    }
}
