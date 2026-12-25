use std::{
    fs::OpenOptions,
    io::{IsTerminal, Write},
    net::IpAddr,
    path::PathBuf,
    process::ExitCode,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use netutil_core::{
    Inventory, IpRange,
    http::{self, HttpRequest},
    net,
    scan::{self, ScanOptions},
    snmp::{self, Row, SetValue, SnmpTarget},
    ssh::{self, SshTarget},
    update::{self, Update},
    wol,
};
use tokio::sync::mpsc;

/// Découvrir et piloter les équipements d'un réseau.
///
/// CIBLE désigne un équipement par son nom, son nom d'hôte, son IP ou sa MAC.
#[derive(Parser)]
#[command(name = "netutil", version)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Afficher les interfaces réseau
    Interfaces,
    /// Scanner un réseau et mettre à jour l'inventaire
    Scan {
        /// Réseau ou plage : 192.168.1.0/24, 192.168.1.10-50 (par défaut : le réseau local)
        network: Option<IpRange>,
        /// Ports TCP à tester, séparés par des virgules
        #[arg(short, long, value_delimiter = ',')]
        ports: Vec<u16>,
        /// Délai par connexion, en millisecondes
        #[arg(long, default_value_t = 500)]
        timeout: u64,
        #[arg(long)]
        json: bool,
        /// Autoriser une plage d'adresses publiques (avec l'accord de son propriétaire)
        #[arg(long)]
        allow_public: bool,
    },
    /// Scanner les 65 535 ports TCP d'un équipement
    Ports {
        cible: String,
        /// Autoriser une adresse publique (avec l'accord de son propriétaire)
        #[arg(long)]
        allow_public: bool,
    },
    /// Afficher l'inventaire
    List {
        #[arg(long)]
        json: bool,
    },
    /// Donner un nom à un équipement
    Rename { cible: String, nom: String },
    /// Retirer un équipement de l'inventaire
    Forget { cible: String },
    /// Allumer une machine (Wake-on-LAN)
    Wake { cible: String },
    /// Ouvrir une session SSH, ou exécuter une commande
    Ssh {
        #[command(flatten)]
        ssh: SshArgs,
        /// Commande à exécuter, après « -- »
        #[arg(last = true)]
        commande: Vec<String>,
    },
    /// Lire par SSH le matériel exact d'une machine (Radxa, Raspberry Pi, PC…)
    Identify {
        #[command(flatten)]
        ssh: SshArgs,
    },
    /// Sauvegarder par SSH la configuration d'un équipement
    Backup {
        #[command(flatten)]
        ssh: SshArgs,
        /// Famille : cisco, mikrotik, junos ou openwrt
        #[arg(long)]
        profil: String,
        /// Fichier à créer (jamais écrasé)
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Chercher une nouvelle version sur GitHub
    Update,
    /// Lire ou modifier un équipement par SNMP v2c
    Snmp {
        #[command(subcommand)]
        action: SnmpCmd,
    },
    /// Envoyer une requête HTTP à l'API d'un équipement
    Http {
        methode: String,
        url: String,
        /// En-tête « Nom: valeur » (répétable)
        #[arg(short = 'H', long = "header")]
        headers: Vec<String>,
        #[arg(short, long)]
        data: Option<String>,
        /// Accepter un certificat auto-signé
        #[arg(short = 'k', long)]
        insecure: bool,
        /// Ne pas demander confirmation
        #[arg(short, long)]
        yes: bool,
    },
}

#[derive(Args)]
struct SshArgs {
    cible: String,
    #[arg(short, long)]
    user: Option<String>,
    #[arg(short, long)]
    port: Option<u16>,
}

#[derive(Args)]
struct SnmpArgs {
    cible: String,
    #[arg(
        short,
        long,
        env = "NETUTIL_COMMUNITY",
        hide_env_values = true,
        default_value = "public"
    )]
    community: String,
    #[arg(short, long, default_value_t = 161)]
    port: u16,
}

#[derive(Subcommand)]
enum SnmpCmd {
    /// Identité de l'équipement
    Info {
        #[command(flatten)]
        snmp: SnmpArgs,
    },
    /// Lire des variables
    Get {
        #[command(flatten)]
        snmp: SnmpArgs,
        #[arg(required = true)]
        oids: Vec<String>,
    },
    /// Parcourir une branche
    Walk {
        #[command(flatten)]
        snmp: SnmpArgs,
        #[arg(default_value = "1.3.6.1.2.1.1")]
        oid: String,
    },
    /// Modifier une variable ; valeur notée type:valeur (i, u, s ou a)
    Set {
        #[command(flatten)]
        snmp: SnmpArgs,
        oid: String,
        valeur: SetValue,
        /// Ne pas demander confirmation
        #[arg(short, long)]
        yes: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let runtime = tokio::runtime::Runtime::new().expect("démarrage de Tokio");
    let result = runtime.block_on(run(cli.command));
    // Une résolution DNS inverse lente ne doit pas retarder la sortie.
    runtime.shutdown_background();
    match result {
        Ok(code) => code,
        Err(e) => {
            eprintln!("Erreur : {e:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(command: Cmd) -> Result<ExitCode> {
    match command {
        Cmd::Interfaces => {
            for i in net::interfaces()? {
                println!("{:<12} {:<18} réseau {}", i.name, i.net.addr(), i.net.trunc());
            }
        }
        Cmd::Scan {
            network,
            ports,
            timeout,
            json,
            allow_public,
        } => {
            let network = match network {
                Some(range) => range,
                None => net::default_network()
                    .context("aucun réseau local trouvé ; précisez-le en argument")?
                    .into(),
            };
            eprintln!("Scan de {network}…");
            let mut options = ScanOptions::new(network.clone());
            options.timeout = Duration::from_millis(timeout.max(1));
            options.allow_public = allow_public;
            if !ports.is_empty() {
                options.ports = ports;
            }
            let (tx, printer) = progress_line();
            let tested = options.ports.clone();
            let result = scan::scan(options, Some(tx)).await;
            printer.await.ok();
            let devices = result?;
            let ips: Vec<_> = devices.iter().map(|d| d.ip).collect();
            let (inventory, ()) = Inventory::edit(|inv| {
                inv.record_scan(&network, devices, &tested);
                Ok(())
            })?;
            let seen = Inventory {
                devices: inventory
                    .devices
                    .into_iter()
                    .filter(|d| d.ip.is_some() && ips.contains(&d.ip))
                    .collect(),
            };
            print_devices(&seen, json)?;
        }
        Cmd::Ports { cible, allow_public } => {
            let inventory = Inventory::load()?;
            let host = inventory.host(&cible)?;
            let ip = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .with_context(|| format!("hôte introuvable : {host}"))?
                .find_map(|address| match address.ip() {
                    IpAddr::V4(ip) => Some(ip),
                    IpAddr::V6(_) => None,
                })
                .with_context(|| format!("aucune adresse IPv4 pour {host}"))?;
            eprintln!("Scan des ports de {ip}…");
            let (tx, printer) = progress_line();
            let result = scan::scan_ports(ip, allow_public, Some(tx)).await;
            printer.await.ok();
            let found = result?;
            for e in &found {
                println!("{:<6} {}", e.port, e.name);
            }
            eprintln!("{} port(s) ouvert(s)", found.len());
            if inventory.find(&cible)?.is_some() {
                Inventory::edit(|inv| {
                    let i = known(inv, &cible)?;
                    inv.devices[i].ports = found.iter().map(|e| e.port).collect();
                    inv.devices[i].endpoints = found;
                    Ok(())
                })?;
            }
        }
        Cmd::List { json } => print_devices(&Inventory::load()?, json)?,
        Cmd::Rename { cible, nom } => {
            let nom = nom.trim().to_owned();
            Inventory::edit(|inv| {
                let i = known(inv, &cible)?;
                inv.devices[i].name = (!nom.is_empty()).then_some(nom);
                Ok(())
            })?;
        }
        Cmd::Forget { cible } => {
            let (_, device) = Inventory::edit(|inv| {
                let i = known(inv, &cible)?;
                Ok(inv.devices.remove(i))
            })?;
            println!("{} retiré de l'inventaire.", device.label());
        }
        Cmd::Wake { cible } => {
            let mac = match cible.parse() {
                Ok(mac) => mac,
                Err(_) => {
                    let inv = Inventory::load()?;
                    let i = known(&inv, &cible)?;
                    inv.devices[i].mac.context("adresse MAC inconnue pour cet équipement")?
                }
            };
            wol::wake(mac).await?;
            println!("Paquet Wake-on-LAN envoyé à {mac} (aucun accusé de réception n'existe).");
        }
        Cmd::Ssh { ssh: args, commande } => {
            let command = (!commande.is_empty()).then(|| commande.join(" "));
            let code = ssh::interactive(&args.target()?, command.as_deref()).await?;
            return Ok(ExitCode::from(code.and_then(|c| u8::try_from(c).ok()).unwrap_or(1)));
        }
        Cmd::Identify { ssh: args } => {
            known(&Inventory::load()?, &args.cible)?;
            let limit = Duration::from_secs(60);
            let out = ssh::run(&args.target()?, ssh::HARDWARE_COMMAND, &ssh::Auth::Terminal, limit).await?;
            let hardware = ssh::parse_hardware(&out.stdout).context("cette machine n'indique pas son matériel")?;
            println!("{}", hardware.model);
            Inventory::edit(|inv| {
                let i = known(inv, &args.cible)?;
                inv.devices[i].set_hardware(hardware);
                Ok(())
            })?;
        }
        Cmd::Backup {
            ssh: args,
            profil,
            output,
        } => {
            let (_, command) = ssh::BACKUP_COMMANDS
                .iter()
                .find(|(name, _)| *name == profil)
                .with_context(|| {
                    let names: Vec<_> = ssh::BACKUP_COMMANDS.iter().map(|(name, _)| *name).collect();
                    format!("profil inconnu : {profil} (disponibles : {})", names.join(", "))
                })?;
            let out = ssh::run(&args.target()?, command, &ssh::Auth::Terminal, Duration::from_secs(120)).await?;
            if out.code != Some(0) || out.stdout.trim().is_empty() {
                bail!(
                    "sauvegarde refusée ou vide : {}{}",
                    out.stdout.trim(),
                    out.stderr.trim()
                );
            }
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            // Une configuration contient souvent des secrets.
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            let mut file = options
                .open(&output)
                .with_context(|| format!("création de {}", output.display()))?;
            file.write_all(out.stdout.as_bytes())?;
            println!("Configuration enregistrée dans {}", output.display());
        }
        Cmd::Update => match update::check().await? {
            Update::Available { version, url } => println!("Version {version} disponible : {url}"),
            Update::UpToDate => println!("À jour (version {}).", update::CURRENT),
            Update::NoRelease => println!("Aucune version publiée pour l'instant."),
        },
        Cmd::Snmp { action } => match action {
            SnmpCmd::Info { snmp } => print_rows(snmp::system_info(&snmp.target()?).await?),
            SnmpCmd::Get { snmp, oids } => {
                let oids: Vec<&str> = oids.iter().map(String::as_str).collect();
                print_rows(snmp::get(&snmp.target()?, &oids).await?)
            }
            SnmpCmd::Walk { snmp, oid } => print_rows(snmp::walk(&snmp.target()?, &oid).await?),
            SnmpCmd::Set { snmp, oid, valeur, yes } => {
                let target = snmp.target()?;
                confirm(yes, &format!("Écrire {valeur:?} dans {oid} sur {} ?", target.host))?;
                print_rows(snmp::set(&target, &oid, &valeur).await?)
            }
        },
        Cmd::Http {
            methode,
            url,
            headers,
            data,
            insecure,
            yes,
        } => {
            let request = HttpRequest {
                method: methode,
                url,
                headers,
                body: data,
                insecure,
            };
            if request.is_write() {
                confirm(yes, &format!("Envoyer {} {} ?", request.method, request.url))?;
            }
            let response = http::send(&request).await?;
            eprintln!("{}", response.status);
            if let Some(location) = response.location {
                eprintln!("Redirection non suivie vers {location}");
            }
            println!("{}", response.body);
            if response.truncated {
                eprintln!("(réponse tronquée)");
            }
            if !response.success {
                return Ok(ExitCode::FAILURE);
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

impl SshArgs {
    fn target(&self) -> Result<SshTarget> {
        Ok(SshTarget {
            host: Inventory::load()?.host(&self.cible)?,
            user: self.user.clone(),
            port: self.port,
        })
    }
}

impl SnmpArgs {
    fn target(&self) -> Result<SnmpTarget> {
        let host = Inventory::load()?.host(&self.cible)?;
        Ok(SnmpTarget {
            host,
            port: self.port,
            community: self.community.clone(),
        })
    }
}

/// Affiche la progression sur une seule ligne, uniquement dans un terminal.
fn progress_line() -> (mpsc::UnboundedSender<scan::Progress>, tokio::task::JoinHandle<()>) {
    let (tx, mut rx) = mpsc::unbounded_channel::<scan::Progress>();
    let show = std::io::stderr().is_terminal();
    let printer = tokio::spawn(async move {
        while let Some(p) = rx.recv().await {
            if show {
                eprint!("\r\x1b[K{} {}/{}", p.phase, p.done, p.total);
            }
        }
        if show {
            eprint!("\r\x1b[K");
        }
    });
    (tx, printer)
}

fn known(inventory: &Inventory, target: &str) -> Result<usize> {
    inventory
        .find(target)?
        .with_context(|| format!("« {target} » n'est pas dans l'inventaire"))
}

fn confirm(yes: bool, question: &str) -> Result<()> {
    if yes {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        bail!("modification non confirmée ; ajoutez --yes hors d'un terminal");
    }
    eprint!("{question} [o/N] ");
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if !["o", "oui"].contains(&answer.trim().to_lowercase().as_str()) {
        bail!("annulé");
    }
    Ok(())
}

fn print_rows(rows: Vec<Row>) {
    if rows.is_empty() {
        eprintln!("Aucune donnée.");
    }
    for row in rows {
        println!("{} = {}", row.oid, row.value);
    }
}

fn print_devices(inventory: &Inventory, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(&inventory.devices)?);
        return Ok(());
    }
    println!(
        "{:<16} {:<18} {:<30} {:<24} {:<22} SERVICES ET PORTS",
        "IP", "MAC", "TYPE", "NOM", "FABRICANT"
    );
    for d in &inventory.devices {
        let cut = |s: String, n: usize| s.chars().take(n).collect::<String>();
        println!(
            "{:<16} {:<18} {:<30} {:<24} {:<22} {}",
            d.ip.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
            d.mac.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
            cut(d.type_label(), 30),
            cut(d.name.clone().or(d.hostname.clone()).unwrap_or_else(|| "-".into()), 24),
            cut(d.vendor.clone().unwrap_or_else(|| "-".into()), 22),
            match d.services_text() {
                _ if d.offline => "(hors ligne)".into(),
                text if text.is_empty() => d.ports_text(),
                text => format!("{text} · {}", d.ports_text()),
            },
        );
    }
    eprintln!("{} équipement(s)", inventory.devices.len());
    Ok(())
}
