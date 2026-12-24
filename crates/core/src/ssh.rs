//! S'appuie sur le client OpenSSH du système (présent sur macOS, Linux et Windows 10+) :
//! clés, agent, `~/.ssh/config` et `known_hosts` de l'utilisateur s'appliquent tels quels.

use std::{fmt, process::Stdio, time::Duration};

use anyhow::{Context, Result, bail};
use tokio::{process::Command, time::timeout};

use crate::net;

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

/// Manière de répondre aux questions de `ssh`.
#[derive(Clone)]
pub enum Auth {
    /// `ssh` interroge directement le terminal de l'utilisateur.
    Terminal,
    /// Sans terminal : l'exécutable courant est rappelé par `ssh` (mécanisme `SSH_ASKPASS`) et
    /// répond à sa place ; il doit donc appeler [`askpass`] au tout début de `main`.
    Askpass {
        /// Absent : clés et agent seulement.
        password: Option<String>,
        /// Empreinte de clé d'hôte que l'utilisateur vient d'approuver.
        fingerprint: Option<String>,
    },
}

/// Première connexion à cet hôte : l'utilisateur doit approuver son empreinte.
#[derive(Debug, Clone, PartialEq)]
pub struct UnknownHost {
    pub fingerprint: String,
}

impl fmt::Display for UnknownHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "clé d'hôte inconnue, empreinte {}", self.fingerprint)
    }
}

impl std::error::Error for UnknownHost {}

const ASKPASS: &str = "NETUTIL_ASKPASS";
const PASSWORD: &str = "NETUTIL_ASKPASS_PASSWORD";
const FINGERPRINT: &str = "NETUTIL_ASKPASS_FINGERPRINT";
/// Compte auquel réserver le mot de passe, quand un autre serveur peut aussi en demander un.
const ACCOUNT: &str = "NETUTIL_ASKPASS_ACCOUNT";
const UNKNOWN_HOST: &str = "netutil-unknown-host ";

/// Rôle de répondeur `SSH_ASKPASS`. `None` au lancement normal ; sinon, code de sortie à renvoyer.
pub fn askpass() -> Option<u8> {
    std::env::var_os(ASKPASS)?;
    let prompt = std::env::args().nth(1).unwrap_or_default();
    let var = |name| std::env::var(name).ok();
    match answer(&prompt, var(PASSWORD), var(FINGERPRINT), var(ACCOUNT)) {
        Ok(reply) => {
            println!("{reply}");
            Some(0)
        }
        Err(message) => {
            // `ssh` nous transmet sa sortie d'erreur, que `run` relit.
            eprintln!("{message}");
            Some(1)
        }
    }
}

fn answer(
    prompt: &str,
    password: Option<String>,
    approved: Option<String>,
    account: Option<String>,
) -> Result<String, String> {
    if let Some(fingerprint) = prompt
        .split_whitespace()
        .find(|w| w.starts_with("SHA256:"))
        .map(|w| w.trim_end_matches('.'))
        && prompt.contains("continue connecting")
    {
        // `ssh` accepte l'empreinte comme réponse et la compare lui-même à la clé reçue.
        // Avec un rebond, plusieurs hôtes peuvent être inconnus : chacun doit être approuvé.
        return match approved {
            Some(approved) if approved == fingerprint => Ok(approved),
            _ => Err(format!("{UNKNOWN_HOST}{fingerprint}")),
        };
    }
    // Ne pas livrer le mot de passe à une autre question (phrase secrète d'une clé, code à usage unique).
    // Avec un rebond, ne pas le livrer non plus au serveur intermédiaire. OpenSSH écrit
    // « compte@hôte's password: » ou « (compte@hôte) question du serveur ».
    let expected = account.is_none_or(|account| {
        prompt.starts_with(&format!("{account}'s password")) || prompt.starts_with(&format!("({account}) "))
    });
    match password {
        Some(password) if expected && prompt.to_lowercase().contains("password") => Ok(password),
        _ => Err(String::new()),
    }
}

/// Compte visé, tel que `ssh` le nomme dans ses questions, si la connexion passe par un autre
/// serveur. `config` est la configuration affichée par `ssh -G`.
fn proxied_account(config: &str) -> Option<String> {
    let value = |key: &str| {
        let mut lines = config.lines().filter_map(|l| l.trim_end().split_once(' '));
        lines.find(|(k, v)| *k == key && *v != "none").map(|(_, v)| v)
    };
    value("proxyjump").or(value("proxycommand"))?;
    let host = value("hostkeyalias").or(value("hostname")).unwrap_or_default();
    Some(format!("{}@{host}", value("user").unwrap_or_default()))
}

/// Configuration que `ssh` appliquera à cette cible, sans s'y connecter.
async fn effective_config(target: &SshTarget) -> Result<String> {
    let mut ssh = net::command("ssh");
    ssh.arg("-G").args(target.args()?).stdin(Stdio::null());
    let out = timeout(Duration::from_secs(10), ssh.output())
        .await
        .context("lecture de la configuration SSH trop longue")?
        .context("impossible de lancer le client « ssh » du système")?;
    if !out.status.success() {
        bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Exécute une commande et recueille sa sortie.
pub async fn run(target: &SshTarget, command: &str, auth: &Auth, limit: Duration) -> Result<SshOutput> {
    let mut ssh = Command::new("ssh");
    if let Auth::Askpass { password, fingerprint } = auth {
        ssh.args(["-o", "NumberOfPasswordPrompts=1", "-o", "StrictHostKeyChecking=ask"]);
        if password.is_some() {
            // Sinon, un agent bien garni épuise les essais avant le mot de passe.
            ssh.args(["-o", "PreferredAuthentications=password,keyboard-interactive"]);
        }
        ssh.env("SSH_ASKPASS", std::env::current_exe()?)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env(ASKPASS, "1")
            .env_remove(PASSWORD)
            .env_remove(ACCOUNT)
            .env_remove(FINGERPRINT);
        if std::env::var_os("DISPLAY").is_none() {
            ssh.env("DISPLAY", ":0");
        }
        // L'environnement d'un processus n'est lisible que par son propriétaire, contrairement
        // à ses arguments.
        if let Some(password) = password {
            ssh.env(PASSWORD, password);
            if let Some(account) = proxied_account(&effective_config(target).await?) {
                ssh.env(ACCOUNT, account);
            }
        }
        if let Some(fingerprint) = fingerprint {
            ssh.env(FINGERPRINT, fingerprint);
        }
        ssh.stdin(Stdio::null());
        // Pas de fenêtre de console éphémère sous Windows (CREATE_NO_WINDOW).
        #[cfg(windows)]
        ssh.creation_flags(0x0800_0000);
    }
    let child = ssh.args(target.args()?).arg(command).kill_on_drop(true);
    child.stdout(Stdio::piped()).stderr(Stdio::piped());
    let child = child
        .spawn()
        .context("impossible de lancer le client « ssh » du système")?;
    let out = timeout(limit, child.wait_with_output())
        .await
        .map_err(|_| anyhow::anyhow!("pas de fin de commande SSH après {} s", limit.as_secs()))??;
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    // 255 est le code réservé par ssh à ses propres erreurs.
    if out.status.code() == Some(255) {
        if let Some(fingerprint) = stderr.lines().find_map(|l| l.trim().strip_prefix(UNKNOWN_HOST)) {
            return Err(UnknownHost {
                fingerprint: fingerprint.into(),
            }
            .into());
        }
        let hint = if stderr.contains("IDENTIFICATION HAS CHANGED") {
            "\nLa clé de cet hôte a changé : réinstallation, ou interception. Vérifiez avant de la retirer de known_hosts."
        } else if stderr.contains("Permission denied") {
            "\nAccès refusé : vérifiez l'utilisateur et le mot de passe, ou la clé SSH."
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

/// Lit le matériel d'une machine Linux ou macOS, sans rien modifier.
pub const HARDWARE_COMMAND: &str = "\
printf 'model='; (tr -d '\\0' </proc/device-tree/model || cat /sys/class/dmi/id/product_name || sysctl -n hw.model) 2>/dev/null; \
printf '\\nvirt='; systemd-detect-virt 2>/dev/null; \
printf '\\nhost='; uname -n";

#[derive(Clone, Debug, PartialEq)]
pub struct Hardware {
    pub model: String,
    pub hostname: Option<String>,
}

/// Interprète la sortie de [`HARDWARE_COMMAND`].
pub fn parse_hardware(output: &str) -> Option<Hardware> {
    let value = |key: &str| {
        let line = output.lines().find_map(|l| l.strip_prefix(key))?;
        Some(crate::identify::clean(line)).filter(|v| !v.is_empty())
    };
    let model = value("model=");
    let model = match value("virt=").as_deref() {
        None | Some("none") => model?,
        // Un conteneur partage le noyau de son hôte : le modèle lu est celui de l'hôte.
        Some(kind @ ("lxc" | "lxc-libvirt" | "docker" | "podman" | "systemd-nspawn")) => match model {
            Some(model) => format!("Conteneur {kind} sur {model}"),
            None => format!("Conteneur {kind}"),
        },
        Some(kind) => format!("Machine virtuelle {kind}"),
    };
    Some(Hardware {
        model,
        hostname: value("host="),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_only_the_expected_questions() {
        let pass = || Some("secret".to_owned());
        for prompt in ["admin@10.0.0.1's password: ", "(admin@10.0.0.1) Password: "] {
            assert_eq!(answer(prompt, pass(), None, None).unwrap(), "secret");
        }
        assert!(answer("Enter passphrase for key '/k': ", pass(), None, None).is_err());
        assert!(answer("Verification code: ", pass(), None, None).is_err());
        assert!(answer("password: ", None, None, None).is_err());

        let host = "The authenticity of host 'h' can't be established.\n\
                    ED25519 key fingerprint is: SHA256:abc\n\
                    Are you sure you want to continue connecting (yes/no/[fingerprint])? ";
        assert_eq!(
            answer(host, pass(), None, None).unwrap_err(),
            "netutil-unknown-host SHA256:abc"
        );
        let approved = answer(host, pass(), Some("SHA256:abc".into()), None);
        assert_eq!(approved.unwrap(), "SHA256:abc");
        // L'empreinte approuvée est celle d'un autre hôte : demander à nouveau.
        assert!(answer(host, pass(), Some("SHA256:xyz".into()), None).is_err());
    }

    #[test]
    fn never_gives_the_password_to_a_jump_host() {
        let config = "user admin\nhostname 10.0.0.5\nport 22\n";
        assert_eq!(proxied_account(config), None);
        assert_eq!(proxied_account(&format!("{config}proxyjump none\n")), None);
        let account = proxied_account(&format!("{config}proxyjump bob@jump\r\n"));
        assert_eq!(account.as_deref(), Some("admin@10.0.0.5"));
        let alias = proxied_account(&format!("{config}proxycommand nc %h %p\nhostkeyalias nas\n"));
        assert_eq!(alias.as_deref(), Some("admin@nas"));

        let ask = |prompt: &str| answer(prompt, Some("secret".into()), None, account.clone());
        assert!(ask("admin@10.0.0.5's password: ").is_ok());
        assert!(ask("(admin@10.0.0.5) Password: ").is_ok());
        assert!(ask("bob@jump's password: ").is_err());
        assert!(ask("(bob@jump) admin@10.0.0.5's password: ").is_err());
        assert!(ask("Password: ").is_err());
    }

    #[test]
    fn reads_hardware() {
        let read = |text: &str| parse_hardware(text).map(|h| h.model);
        let radxa = parse_hardware("model=Radxa ROCK 5B\nvirt=none\n\nhost=labo\n").unwrap();
        assert_eq!(
            (radxa.model.as_str(), radxa.hostname.as_deref()),
            ("Radxa ROCK 5B", Some("labo"))
        );
        assert_eq!(
            read("model=Radxa ROCK 5B\nvirt=lxc\nhost=a").unwrap(),
            "Conteneur lxc sur Radxa ROCK 5B"
        );
        assert_eq!(
            read("model=Standard PC\n\nvirt=kvm\n\nhost=a").unwrap(),
            "Machine virtuelle kvm"
        );
        assert_eq!(read("model=\nvirt=\nhost=a"), None);
        assert_eq!(read("% Invalid input"), None);
    }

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
