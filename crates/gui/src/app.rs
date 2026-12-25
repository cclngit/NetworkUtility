use std::{
    future::Future,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, Result};
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, IndexPath, Sizable as _, StyledExt as _, Theme, ThemeMode, WindowExt as _,
    button::{Button, ButtonVariants as _},
    checkbox::Checkbox,
    h_flex,
    input::{Input, InputEvent, InputState, Textarea, TextareaState},
    notification::Notification,
    select::{Select, SelectState},
    tab::{Tab, TabBar},
    table::{DataTable, TableEvent, TableState},
    tooltip::Tooltip,
    v_flex,
};
use gpui_kit::prelude::*;
use gpui_kit::*;
use netutil_core::{
    Device, Endpoint, Inventory, IpRange, Key, Settings,
    http::{self, HttpRequest},
    identify, net,
    scan::{self, Progress, ScanOptions},
    services,
    settings::Appearance,
    snmp::{self, Row, SetValue, SnmpTarget},
    ssh::{self, Auth, SshTarget, UnknownHost},
    update::{self, Installer, Update},
    wol,
};
use tokio::{runtime::Handle, sync::mpsc, task::AbortHandle};

use crate::table::DeviceTable;

const METHODS: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];
const SSH_PRESETS: [(&str, &str); 4] = [
    ("Uptime", "uptime"),
    ("Config Cisco", "show running-config"),
    ("Export MikroTik", "/export"),
    ("Redémarrer (Linux)", "sudo -n reboot"),
];

/// Scan de tous les ports d'un équipement, en cours.
struct PortScan {
    device: Key,
    progress: f32,
    abort: AbortHandle,
}

/// Titre des confirmations avant une action qui modifie l'équipement.
const MODIFY: &str = "Modifier l'équipement ?";

/// Commande SSH prête à partir, conservée pour être relancée après approbation de l'hôte.
#[derive(Clone)]
struct SshJob {
    label: String,
    target: SshTarget,
    command: String,
    password: Option<String>,
    /// Lecture du matériel : la sortie complète la fiche de l'équipement `device`.
    identify: bool,
    device: Key,
}

pub struct NetApp {
    runtime: Handle,
    table: Entity<TableState<DeviceTable>>,
    selected: Option<Device>,
    tab: usize,
    network: Entity<InputState>,
    filter: Entity<InputState>,
    name: Entity<InputState>,
    hardware: Entity<InputState>,
    ssh_user: Entity<InputState>,
    ssh_port: Entity<InputState>,
    ssh_password: Entity<InputState>,
    ssh_command: Entity<InputState>,
    community: Entity<InputState>,
    oid: Entity<InputState>,
    set_value: Entity<InputState>,
    method: Entity<SelectState<Vec<&'static str>>>,
    url: Entity<InputState>,
    header: Entity<InputState>,
    body: Entity<InputState>,
    insecure: bool,
    settings: Settings,
    settings_open: bool,
    /// Champs de la page Paramètres, appliqués à l'enregistrement.
    timeout: Entity<InputState>,
    extra_ports: Entity<InputState>,
    default_user: Entity<InputState>,
    checking_update: bool,
    /// Téléchargement ou installation d'une version, avec le texte du bouton.
    updating: Option<SharedString>,
    output: Entity<TextareaState>,
    output_title: SharedString,
    scanning: Option<Progress>,
    scan_abort: Option<AbortHandle>,
    port_scan: Option<PortScan>,
    /// Une seule action à la fois, pour que le résultat affiché soit sans ambiguïté.
    busy: bool,
    _subscriptions: Vec<Subscription>,
}

impl NetApp {
    pub fn new(runtime: Handle, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let (settings, settings_error) = match Settings::load() {
            Ok(settings) => (settings, None),
            Err(e) => (Settings::default(), Some(e)),
        };
        apply_appearance(settings.appearance, window, cx);
        let mut input = |placeholder: &'static str, value: String| {
            cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(placeholder)
                    .default_value(value)
            })
        };
        let network = input(
            "192.168.1.0/24 ou 192.168.1.10-50",
            net::default_network().map(|n| n.to_string()).unwrap_or_default(),
        );
        let filter = input("Filtrer…", String::new());
        let name = input("Nom de l'équipement", String::new());
        let hardware = input("Matériel (ex. Radxa ROCK 5B)", String::new());
        let ssh_user = input("Utilisateur", settings.ssh_user.clone());
        let ssh_port = input("22", String::new());
        let ssh_password = input("Mot de passe (facultatif)", String::new());
        let ssh_command = input("Commande", String::new());
        let timeout = input("500", settings.timeout_ms.to_string());
        let extra_ports = input(
            "8081, 9000-9010",
            settings
                .extra_ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", "),
        );
        let default_user = input("admin", settings.ssh_user.clone());
        let community = input("Communauté", "public".into());
        let oid = input("OID", "1.3.6.1.2.1.1".into());
        let set_value = input("s:texte, i:1, u:1 ou a:10.0.0.1", String::new());
        let url = input("http://…", String::new());
        let header = input("Authorization: Bearer …", String::new());
        let body = input("Corps de la requête", String::new());
        ssh_password.update(cx, |state, cx| state.set_masked(true, window, cx));
        community.update(cx, |state, cx| state.set_masked(true, window, cx));
        header.update(cx, |state, cx| state.set_masked(true, window, cx));

        let method = cx.new(|cx| SelectState::new(METHODS.to_vec(), Some(IndexPath::default()), window, cx));
        let output = cx.new(|cx| TextareaState::new(window, cx));
        let table = cx.new(|cx| TableState::new(DeviceTable::default(), window, cx).col_movable(false));

        let subscriptions = vec![
            cx.observe_window_appearance(window, |this, window, cx| {
                apply_appearance(this.settings.appearance, window, cx);
            }),
            cx.subscribe_in(&ssh_password, window, |this, _, event, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.run_ssh(window, cx);
                }
            }),
            cx.subscribe(&filter, |this, input, event, cx| {
                if matches!(event, InputEvent::Change) {
                    let text = input.read(cx).value();
                    this.table.update(cx, |table, _| table.delegate_mut().set_filter(&text));
                    this.sync_selection(cx);
                }
            }),
            cx.subscribe_in(&table, window, |this, table, event, window, cx| {
                if let TableEvent::SelectRow(row) = event {
                    let device = table.read(cx).delegate().rows.get(*row).cloned();
                    this.select(device, window, cx);
                }
            }),
            cx.subscribe_in(&network, window, |this, _, event, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.scan(window, cx);
                }
            }),
            cx.subscribe_in(&ssh_command, window, |this, _, event, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.run_ssh(window, cx);
                }
            }),
            cx.subscribe_in(&name, window, |this, _, event, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.rename(window, cx);
                }
            }),
        ];

        let mut app = Self {
            runtime,
            table,
            selected: None,
            tab: 0,
            network,
            filter,
            name,
            hardware,
            ssh_user,
            ssh_port,
            ssh_password,
            ssh_command,
            community,
            oid,
            set_value,
            method,
            url,
            header,
            body,
            insecure: false,
            settings,
            settings_open: false,
            timeout,
            extra_ports,
            default_user,
            checking_update: false,
            updating: None,
            output,
            output_title: "Résultat".into(),
            scanning: None,
            scan_abort: None,
            port_scan: None,
            busy: false,
            _subscriptions: subscriptions,
        };
        if let Some(e) = settings_error {
            window.push_notification(Notification::error(format!("{e:#}")), cx);
        }
        if app.settings.check_updates {
            app.check_updates(true, window, cx);
        }
        match Inventory::load() {
            Ok(inventory) => app.show_inventory(inventory, cx),
            Err(e) => app.show_output("Inventaire".into(), format!("Erreur : {e:#}"), window, cx),
        }
        app
    }

    // --- Inventaire et sélection ---

    fn show_inventory(&mut self, inventory: Inventory, cx: &mut Context<Self>) {
        if let Some(current) = &self.selected {
            let index = inventory.position(&current.key());
            self.selected = index.map(|i| inventory.devices[i].clone());
        }
        self.table
            .update(cx, |table, _| table.delegate_mut().set_devices(inventory.devices));
        self.sync_selection(cx);
    }

    /// Les lignes ont bougé : replace la surbrillance sur l'équipement choisi.
    fn sync_selection(&mut self, cx: &mut Context<Self>) {
        let id = self.selected.as_ref().map(Device::key);
        self.table.update(cx, |table, cx| {
            let row = table.delegate().rows.iter().position(|d| Some(d.key()) == id);
            match row {
                Some(row) if table.selected_row() != Some(row) => table.set_selected_row(row, cx),
                None => table.clear_selection(cx),
                _ => {}
            }
            cx.notify();
        });
        cx.notify();
    }

    fn select(&mut self, device: Option<Device>, window: &mut Window, cx: &mut Context<Self>) {
        if device.as_ref().map(Device::key) == self.selected.as_ref().map(Device::key) {
            return;
        }
        let name = device.as_ref().and_then(|d| d.name.clone()).unwrap_or_default();
        let url = device.as_ref().and_then(|d| Some(identify::web_url(d.ip?, &d.ports)));
        let hardware = device.as_ref().and_then(|d| d.hardware.clone()).unwrap_or_default();
        self.name.update(cx, |s, cx| s.set_value(name, window, cx));
        self.hardware.update(cx, |s, cx| s.set_value(hardware, window, cx));
        self.url
            .update(cx, |s, cx| s.set_value(url.unwrap_or_default(), window, cx));
        // Un secret saisi pour un équipement ne doit pas partir vers le suivant.
        self.ssh_password.update(cx, |s, cx| s.set_value("", window, cx));
        self.header.update(cx, |s, cx| s.set_value("", window, cx));
        self.body.update(cx, |s, cx| s.set_value("", window, cx));
        self.community.update(cx, |s, cx| s.set_value("public", window, cx));
        // Réglages propres à l'équipement précédent.
        self.ssh_port.update(cx, |s, cx| s.set_value("", window, cx));
        self.insecure = false;
        self.selected = device;
        cx.notify();
    }

    fn edit_selected(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
        change: impl FnOnce(&mut Inventory, usize),
    ) {
        let Some(device) = &self.selected else { return };
        let id = device.key();
        let result = Inventory::edit(|inventory| {
            let index = inventory.position(&id).context("équipement absent de l'inventaire")?;
            change(inventory, index);
            Ok(())
        });
        match result {
            Ok((inventory, ())) => self.show_inventory(inventory, cx),
            Err(e) => window.push_notification(Notification::error(format!("{e:#}")), cx),
        }
    }

    fn rename(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let name = self.name.read(cx).value().trim().to_owned();
        let hardware = self.hardware.read(cx).value().trim().to_owned();
        self.edit_selected(window, cx, |inventory, i| {
            inventory.devices[i].name = (!name.is_empty()).then_some(name);
            inventory.devices[i].hardware = (!hardware.is_empty()).then_some(hardware);
        });
    }

    // --- Actions réseau ---

    fn scan(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.scanning.is_some() {
            return;
        }
        let network = match self.network.read(cx).value().parse::<IpRange>() {
            Ok(range) => range,
            Err(e) => return window.push_notification(Notification::error(e.to_string()), cx),
        };
        self.scanning = Some(Progress {
            phase: "Découverte",
            done: 0,
            total: 0,
        });
        cx.notify();
        let mut options = ScanOptions::new(network.clone());
        options.timeout = Duration::from_millis(self.settings.timeout_ms);
        options.ports.extend(&self.settings.extra_ports);
        options.ports.sort_unstable();
        options.ports.dedup();
        let tested = options.ports.clone();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let task = self.runtime.spawn(scan::scan(options, Some(tx)));
        self.scan_abort = Some(task.abort_handle());
        cx.spawn_in(window, async move |this, cx| {
            while let Some(progress) = rx.recv().await {
                this.update(cx, |this, cx| {
                    this.scanning = Some(progress);
                    cx.notify();
                })?;
            }
            let result = task.await;
            this.update_in(cx, |this, window, cx| {
                (this.scanning, this.scan_abort) = (None, None);
                cx.notify();
                let result = match result {
                    Err(e) if e.is_cancelled() => return,
                    result => result.map_err(anyhow::Error::from).and_then(|r| r),
                };
                let count = result.as_ref().map_or(0, Vec::len);
                let merged = result.and_then(|devices| {
                    Inventory::edit(|inventory| {
                        inventory.record_scan(&network, devices, &tested);
                        Ok(())
                    })
                });
                match merged {
                    Ok((inventory, ())) => {
                        this.show_inventory(inventory, cx);
                        let text = format!("{count} équipement(s) trouvé(s) sur {network}");
                        window.push_notification(Notification::success(text), cx);
                    }
                    Err(e) => window.push_notification(Notification::error(format!("{e:#}")), cx),
                }
            })
        })
        .detach_and_log_err(cx);
    }

    /// Oublie tous les équipements, après confirmation, puis scanne à nouveau.
    fn clear_and_scan(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        // Une saisie invalide empêcherait le scan : ne rien effacer dans ce cas.
        let network = match self.network.read(cx).value().parse::<IpRange>() {
            Ok(range) => range,
            Err(e) => return window.push_notification(Notification::error(e.to_string()), cx),
        };
        let question = format!(
            "Tous les équipements seront oubliés, sur tous les réseaux, avec les noms et le matériel que \
             vous avez saisis. {network} sera ensuite scanné. Cette action est définitive."
        );
        self.confirm(
            "Tout effacer ?",
            question,
            "Tout effacer",
            window,
            cx,
            |this, window, cx| {
                if this.scanning.is_some() {
                    return;
                }
                let cleared = Inventory::edit(|inventory| {
                    inventory.devices.clear();
                    Ok(())
                });
                match cleared {
                    Ok((inventory, ())) => {
                        this.show_inventory(inventory, cx);
                        this.scan(window, cx);
                    }
                    Err(e) => window.push_notification(Notification::error(format!("{e:#}")), cx),
                }
            },
        );
    }

    /// Lance le scan du réseau, ou arrête celui qui tourne.
    fn toggle_scan(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        match &self.scan_abort {
            Some(abort) => abort.abort(),
            None => self.scan(window, cx),
        }
    }

    /// Lance le scan de tous les ports de l'équipement choisi, ou arrête celui qui tourne.
    fn toggle_port_scan(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(scan) = &self.port_scan {
            scan.abort.abort();
            return;
        }
        let Some(device) = &self.selected else { return };
        let Some(ip) = device.ip else { return };
        let (id, label) = (device.key(), device.label());
        let (tx, mut rx) = mpsc::unbounded_channel();
        let task = self.runtime.spawn(scan::scan_ports(ip, false, Some(tx)));
        self.port_scan = Some(PortScan {
            device: id.clone(),
            progress: 0.,
            abort: task.abort_handle(),
        });
        cx.notify();
        cx.spawn_in(window, async move |this, cx| {
            while let Some(p) = rx.recv().await {
                this.update(cx, |this, cx| {
                    if let Some(scan) = &mut this.port_scan {
                        scan.progress = p.done as f32 / p.total as f32 * 100.;
                        cx.notify();
                    }
                })?;
            }
            let result = task.await;
            this.update_in(cx, |this, window, cx| {
                this.port_scan = None;
                cx.notify();
                let ports = match result {
                    Err(e) if e.is_cancelled() => return,
                    result => result.map_err(anyhow::Error::from).and_then(|r| r),
                };
                let saved = ports.and_then(|ports| {
                    Inventory::edit(|inventory| {
                        if let Some(i) = inventory.position(&id) {
                            inventory.devices[i].ports = ports.iter().map(|e| e.port).collect();
                            inventory.devices[i].endpoints = ports.clone();
                        }
                        Ok(ports)
                    })
                });
                match saved {
                    Ok((inventory, ports)) => {
                        this.show_inventory(inventory, cx);
                        let text = format!("{label} : {} port(s) ouvert(s)", ports.len());
                        window.push_notification(Notification::success(text), cx);
                        // Ne pas effacer le résultat d'une autre action ou d'un autre équipement.
                        if !this.busy && this.selected.as_ref().map(Device::key) == Some(id) {
                            this.show_output(format!("{label} · ports ouverts"), ports_text(&ports), window, cx);
                        }
                    }
                    Err(e) => window.push_notification(Notification::error(format!("{e:#}")), cx),
                }
            })
        })
        .detach_and_log_err(cx);
    }

    /// Exécute une action hors du fil d'interface et affiche son résultat.
    fn run_action(
        &mut self,
        title: String,
        window: &mut Window,
        cx: &mut Context<Self>,
        action: impl Future<Output = Result<String>> + Send + 'static,
    ) {
        self.run_action_or(title, window, cx, action, |_, _, _, _| {});
    }

    /// Comme [`Self::run_action`], suivi d'un traitement propre au résultat.
    fn run_action_or(
        &mut self,
        title: String,
        window: &mut Window,
        cx: &mut Context<Self>,
        action: impl Future<Output = Result<String>> + Send + 'static,
        done: impl FnOnce(&mut Self, &Result<String>, &mut Window, &mut Context<Self>) + 'static,
    ) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.show_output(title.clone(), "En cours…".into(), window, cx);
        let task = self.runtime.spawn(action);
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await.map_err(anyhow::Error::from).and_then(|r| r);
            this.update_in(cx, |this, window, cx| {
                this.busy = false;
                let text = match &result {
                    Ok(text) => text.clone(),
                    Err(e) => format!("Erreur : {e:#}"),
                };
                this.show_output(title, text, window, cx);
                done(this, &result, window, cx);
            })
        })
        .detach_and_log_err(cx);
    }

    fn show_output(&mut self, title: String, text: String, window: &mut Window, cx: &mut Context<Self>) {
        self.output_title = title.into();
        self.output.update(cx, |state, cx| state.set_value(text, window, cx));
        cx.notify();
    }

    /// Demande confirmation avant d'agir.
    fn confirm(
        &self,
        title: &'static str,
        question: String,
        ok: &'static str,
        window: &mut Window,
        cx: &mut Context<Self>,
        action: impl Fn(&mut Self, &mut Window, &mut Context<Self>) + Clone + 'static,
    ) {
        let this = cx.entity();
        window.open_alert_dialog(cx, move |dialog, _, _| {
            let (this, action) = (this.clone(), action.clone());
            dialog
                .title(title)
                .description(question.clone())
                .confirm()
                .ok_text(ok)
                .cancel_text("Annuler")
                .on_ok(move |_, window, cx| {
                    this.update(cx, |this, cx| action(this, window, cx));
                    true
                })
        });
    }

    fn selected_host(&self) -> Option<(String, String)> {
        let device = self.selected.as_ref()?;
        Some((device.label(), device.ip?.to_string()))
    }

    fn wake(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(device) = &self.selected else { return };
        let Some(mac) = device.mac else { return };
        self.run_action(format!("{} · Wake-on-LAN", device.label()), window, cx, async move {
            wol::wake(mac).await?;
            Ok(format!(
                "Paquet envoyé à {mac}. Le protocole ne prévoit pas d'accusé de réception."
            ))
        });
    }

    fn run_ssh(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let command = self.ssh_command.read(cx).value().trim().to_owned();
        self.prepare_ssh(command, false, window, cx);
    }

    fn prepare_ssh(&mut self, command: String, identify: bool, window: &mut Window, cx: &mut Context<Self>) {
        let Some((label, host)) = self.selected_host() else {
            return;
        };
        if command.is_empty() || self.busy {
            return;
        }
        let port = self.ssh_port.read(cx).value().trim().to_owned();
        let port = match port.parse::<u16>() {
            _ if port.is_empty() => None,
            Ok(number) if number != 0 => Some(number),
            _ => {
                let error = format!("port SSH invalide : « {port} »");
                return window.push_notification(Notification::error(error), cx);
            }
        };
        let user = self.ssh_user.read(cx).value().trim().to_owned();
        let password = self.ssh_password.read(cx).value().to_string();
        let job = SshJob {
            label,
            target: SshTarget {
                host,
                user: Some(user),
                port,
            },
            command,
            password: (!password.is_empty()).then_some(password),
            identify,
            device: self.selected.as_ref().map(Device::key).unwrap_or_default(),
        };
        let risky = ["reboot", "reload", "shutdown", "poweroff", "halt", "reset", "erase"];
        let lower = job.command.to_lowercase();
        if risky.iter().any(|word| lower.contains(word)) {
            let question = format!("Exécuter « {} » sur {} ?", job.command, job.label);
            self.confirm(MODIFY, question, "Confirmer", window, cx, move |this, window, cx| {
                this.start_ssh(job.clone(), None, window, cx)
            });
        } else {
            self.start_ssh(job, None, window, cx);
        }
    }

    fn start_ssh(&mut self, job: SshJob, fingerprint: Option<String>, window: &mut Window, cx: &mut Context<Self>) {
        let what = if job.identify { "matériel" } else { &job.command };
        let title = format!("{} · {what}", job.label);
        let auth = Auth::Askpass {
            password: job.password.clone(),
            fingerprint,
        };
        let (target, command) = (job.target.clone(), job.command.clone());
        let action = async move {
            let out = ssh::run(&target, &command, &auth, Duration::from_secs(60)).await?;
            let mut text = out.stdout;
            if !out.stderr.trim().is_empty() {
                text = format!("{text}\n[stderr]\n{}", out.stderr);
            }
            if out.code != Some(0) {
                let code = out.code.map_or("signal".into(), |c| c.to_string());
                text = format!("{text}\n[code de sortie : {code}]");
            }
            Ok(if text.trim().is_empty() {
                "(aucune sortie)".into()
            } else {
                text
            })
        };
        self.run_action_or(title, window, cx, action, move |this, result, window, cx| {
            let error = match result {
                Err(error) => error,
                Ok(output) => {
                    if job.identify {
                        this.save_hardware(&job, output, window, cx);
                    }
                    return;
                }
            };
            // Première connexion : l'utilisateur compare l'empreinte, puis la commande repart.
            if let Some(UnknownHost { fingerprint }) = error.downcast_ref() {
                let fingerprint = fingerprint.clone();
                let question = format!(
                    "Première connexion à {} ({}). Empreinte de sa clé : {fingerprint}. \
                     Continuez seulement si elle correspond à celle de l'équipement.",
                    job.label, job.target.host
                );
                this.confirm(
                    "Faire confiance à cet hôte ?",
                    question,
                    "Faire confiance",
                    window,
                    cx,
                    move |this, window, cx| this.start_ssh(job.clone(), Some(fingerprint.clone()), window, cx),
                );
            }
        });
    }

    fn save_hardware(&mut self, job: &SshJob, output: &str, window: &mut Window, cx: &mut Context<Self>) {
        let Some(hardware) = ssh::parse_hardware(output) else {
            let text = "Cette machine n'indique pas son matériel ; vous pouvez le saisir dans la fiche.";
            return window.push_notification(Notification::warning(text), cx);
        };
        let model = hardware.model.clone();
        let saved = Inventory::edit(|inventory| {
            let i = inventory
                .position(&job.device)
                .context("équipement absent de l'inventaire")?;
            inventory.devices[i].set_hardware(hardware);
            Ok(())
        });
        match saved {
            Ok((inventory, ())) => {
                self.show_inventory(inventory, cx);
                if self.selected.as_ref().map(Device::key).as_ref() == Some(&job.device) {
                    self.hardware.update(cx, |s, cx| s.set_value(model.clone(), window, cx));
                }
                window.push_notification(Notification::success(format!("{} : {model}", job.label)), cx);
            }
            Err(e) => window.push_notification(Notification::error(format!("{e:#}")), cx),
        }
    }

    fn snmp_target(&self, cx: &App) -> Option<(String, SnmpTarget)> {
        let (label, host) = self.selected_host()?;
        Some((
            label,
            SnmpTarget {
                host,
                port: 161,
                community: self.community.read(cx).value().to_string(),
            },
        ))
    }

    fn snmp_info(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some((label, target)) = self.snmp_target(cx) else {
            return;
        };
        self.run_action(format!("{label} · SNMP"), window, cx, async move {
            Ok(rows_text(snmp::system_info(&target).await?))
        });
    }

    fn snmp_read(&mut self, walk: bool, window: &mut Window, cx: &mut Context<Self>) {
        let Some((label, target)) = self.snmp_target(cx) else {
            return;
        };
        let oid = self.oid.read(cx).value().to_string();
        self.run_action(format!("{label} · SNMP {oid}"), window, cx, async move {
            let rows = if walk {
                snmp::walk(&target, &oid).await?
            } else {
                snmp::get(&target, &[&oid]).await?
            };
            Ok(rows_text(rows))
        });
    }

    fn snmp_set(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some((label, target)) = self.snmp_target(cx) else {
            return;
        };
        let oid = self.oid.read(cx).value().to_string();
        let text = self.set_value.read(cx).value().to_string();
        let value: SetValue = match text.parse() {
            Ok(value) => value,
            Err(e) => return window.push_notification(Notification::error(format!("{e:#}")), cx),
        };
        self.confirm(
            MODIFY,
            format!("Écrire « {text} » dans {oid} sur {label} ?"),
            "Confirmer",
            window,
            cx,
            move |this, window, cx| {
                let (target, oid, value) = (target.clone(), oid.clone(), value.clone());
                this.run_action(format!("{label} · écriture SNMP {oid}"), window, cx, async move {
                    Ok(rows_text(snmp::set(&target, &oid, &value).await?))
                });
            },
        );
    }

    fn send_http(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let header = self.header.read(cx).value().trim().to_owned();
        let body = self.body.read(cx).value().to_string();
        let request = HttpRequest {
            method: self.method.read(cx).selected_value().copied().unwrap_or("GET").into(),
            url: self.url.read(cx).value().trim().to_owned(),
            headers: if header.is_empty() { vec![] } else { vec![header] },
            body: (!body.is_empty()).then_some(body),
            insecure: self.insecure,
        };
        let title = format!("{} {}", request.method, request.url);
        let write = request.is_write();
        let question = format!("Envoyer {title} ?");
        let start = move |this: &mut Self, window: &mut Window, cx: &mut Context<Self>| {
            let request = request.clone();
            this.run_action(title.clone(), window, cx, async move {
                let r = http::send(&request).await?;
                let location = r
                    .location
                    .map(|l| format!("\nRedirection non suivie vers {l}"))
                    .unwrap_or_default();
                let cut = if r.truncated { "\n(réponse tronquée)" } else { "" };
                Ok(format!("{}{location}\n\n{}{cut}", r.status, r.body))
            });
        };
        if write {
            self.confirm(MODIFY, question, "Confirmer", window, cx, start);
        } else {
            start(self, window, cx);
        }
    }

    // --- Paramètres et mises à jour ---

    fn save_settings(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let timeout = self.timeout.read(cx).value();
        // Une copie : un champ invalide ne doit pas laisser les autres à moitié appliqués.
        let mut settings = self.settings.clone();
        let result = (|| {
            let timeout_ms = timeout.trim().parse().ok().filter(|ms| (50..=10_000).contains(ms));
            settings.timeout_ms = timeout_ms.context("le délai doit être compris entre 50 et 10000 ms")?;
            settings.extra_ports = services::parse_ports(&self.extra_ports.read(cx).value())?;
            settings.ssh_user = self.default_user.read(cx).value().trim().to_owned();
            settings.save()
        })();
        match result {
            Ok(()) => {
                let user = settings.ssh_user.clone();
                self.settings = settings;
                if !user.is_empty() {
                    self.ssh_user.update(cx, |s, cx| s.set_value(user, window, cx));
                }
                self.settings_open = false;
                window.push_notification(Notification::success("Paramètres enregistrés"), cx);
            }
            Err(e) => window.push_notification(Notification::error(format!("{e:#}")), cx),
        }
        cx.notify();
    }

    /// `quiet` : au démarrage, ne signale que l'existence d'une nouvelle version.
    fn check_updates(&mut self, quiet: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.checking_update || self.updating.is_some() {
            return;
        }
        self.checking_update = true;
        cx.notify();
        let task = self.runtime.spawn(async {
            let update = update::check().await?;
            anyhow::Ok((update, update::installer().await))
        });
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await.map_err(anyhow::Error::from).and_then(|r| r);
            this.update_in(cx, |this, window, cx| {
                this.checking_update = false;
                cx.notify();
                let note = match result {
                    Ok((Update::Available { version, .. }, Some(installer))) => {
                        let question = format!(
                            "Version {version} disponible, vous utilisez la {}. Elle sera téléchargée, sa \
                             signature vérifiée, puis l'application se fermera pour l'installer.",
                            update::CURRENT
                        );
                        this.confirm("Mise à jour disponible", question, "Mettre à jour", window, cx, {
                            move |this, window, cx| this.install_update(installer, version.clone(), window, cx)
                        });
                        return;
                    }
                    // Programme lancé depuis une archive : rien à remplacer proprement.
                    Ok((Update::Available { version, url }, None)) => {
                        let question = format!("Version {version} disponible, vous utilisez la {}.", update::CURRENT);
                        this.confirm("Mise à jour disponible", question, "Ouvrir la page", window, cx, {
                            move |_, _, cx| cx.open_url(&url)
                        });
                        return;
                    }
                    _ if quiet => return,
                    Ok((Update::UpToDate, _)) => Notification::success(format!("À jour (version {})", update::CURRENT)),
                    Ok((Update::NoRelease, _)) => Notification::info("Aucune version publiée pour l'instant"),
                    Err(e) => Notification::error(format!("{e:#}")),
                };
                window.push_notification(note, cx);
            })
        })
        .detach_and_log_err(cx);
    }

    fn install_update(&mut self, installer: Installer, version: String, window: &mut Window, cx: &mut Context<Self>) {
        if self.updating.is_some() {
            return;
        }
        self.updating = Some("Téléchargement…".into());
        cx.notify();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let task = self.runtime.spawn(async move {
            let file = update::download(installer, &version, tx).await?;
            update::install(installer, &file).await
        });
        cx.spawn_in(window, async move |this, cx| {
            while let Some(percent) = rx.recv().await {
                this.update(cx, |this, cx| {
                    this.updating = Some(match percent {
                        100 => "Installation…".into(),
                        _ => format!("Téléchargement {percent} %").into(),
                    });
                    cx.notify();
                })?;
            }
            let result = task.await.map_err(anyhow::Error::from).and_then(|r| r);
            this.update_in(cx, |this, window, cx| {
                this.updating = None;
                cx.notify();
                match result {
                    Ok(()) => cx.quit(),
                    Err(e) => window.push_notification(Notification::error(format!("Mise à jour : {e:#}")), cx),
                }
            })
        })
        .detach_and_log_err(cx);
    }

    // --- Rendu ---

    fn render_settings(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let muted = cx.theme().muted_foreground;
        let field = |label: &'static str, help: &'static str, control: AnyElement| {
            v_flex()
                .gap_1()
                .child(div().font_semibold().child(label))
                .child(control)
                .child(div().text_sm().text_color(muted).child(help))
        };
        const APPEARANCES: [(Appearance, &str); 3] = [
            (Appearance::System, "Système"),
            (Appearance::Light, "Clair"),
            (Appearance::Dark, "Sombre"),
        ];
        let appearance = TabBar::new("appearance")
            .segmented()
            .selected_index(
                APPEARANCES
                    .iter()
                    .position(|a| a.0 == self.settings.appearance)
                    .unwrap_or(0),
            )
            .children(APPEARANCES.map(|(_, label)| Tab::new().label(label)))
            .on_click(cx.listener(|this, index: &usize, window, cx| {
                this.settings.appearance = APPEARANCES[*index].0;
                apply_appearance(this.settings.appearance, window, cx);
                cx.notify();
            }));
        v_flex()
            .p_6()
            .gap_5()
            .w(px(560.))
            .child(div().text_xl().font_semibold().child("Paramètres"))
            .child(field(
                "Apparence",
                "Clair ou sombre, ou comme le système.",
                h_flex().child(appearance).into_any_element(),
            ))
            .child(field(
                "Délai de scan (ms)",
                "Attente par connexion. Augmentez-le si des équipements lents manquent.",
                Input::new(&self.timeout).aria_label("Délai de scan").into_any_element(),
            ))
            .child(field(
                "Ports supplémentaires",
                "Ajoutés aux services courants, homelab et IA testés par le scan réseau.",
                Input::new(&self.extra_ports)
                    .aria_label("Ports supplémentaires")
                    .into_any_element(),
            ))
            .child(field(
                "Utilisateur SSH par défaut",
                "Les mots de passe ne sont jamais enregistrés.",
                Input::new(&self.default_user)
                    .aria_label("Utilisateur SSH par défaut")
                    .into_any_element(),
            ))
            .child(
                Checkbox::new("check-updates")
                    .label("Vérifier les mises à jour au démarrage (contacte GitHub)")
                    .checked(self.settings.check_updates)
                    .on_click(cx.listener(|this, checked: &bool, _, cx| {
                        this.settings.check_updates = *checked;
                        cx.notify();
                    })),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        Button::new("save-settings")
                            .primary()
                            .label("Enregistrer")
                            .on_click(cx.listener(|this, _, window, cx| this.save_settings(window, cx))),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(muted)
                            .child(format!("Version {}", update::CURRENT)),
                    ),
            )
    }

    fn render_toolbar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let table = self.table.read(cx).delegate();
        let status = match self.scanning {
            Some(p) if p.total > 0 => format!("{} : {} / {}", p.phase, p.done, p.total),
            Some(_) => "Scan en cours…".into(),
            None => format!("{} / {} équipements", table.rows.len(), table.total()),
        };
        h_flex()
            .p_3()
            .gap_2()
            .border_b_1()
            .border_color(cx.theme().border)
            .child(
                div()
                    .w(px(230.))
                    .child(Input::new(&self.network).aria_label("Réseau à scanner")),
            )
            .child(
                Button::new("scan")
                    .primary()
                    .label(if self.scanning.is_some() { "Arrêter" } else { "Scanner" })
                    .on_click(cx.listener(|this, _, window, cx| this.toggle_scan(window, cx))),
            )
            .child(
                Button::new("clear-scan")
                    .label("Tout effacer et rescanner")
                    .tooltip("Oublier tous les équipements, puis relancer un scan")
                    .disabled(self.scanning.is_some())
                    .on_click(cx.listener(|this, _, window, cx| this.clear_and_scan(window, cx))),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_sm()
                    .text_color(cx.theme().muted_foreground)
                    .child(status),
            )
            .child(
                div()
                    .w(px(180.))
                    .child(Input::new(&self.filter).cleanable(true).aria_label("Filtre")),
            )
            .child(
                Button::new("updates")
                    .label(self.updating.clone().unwrap_or_else(|| "Mettre à jour".into()))
                    .tooltip("Chercher et installer une nouvelle version")
                    .loading(self.checking_update || self.updating.is_some())
                    .on_click(cx.listener(|this, _, window, cx| this.check_updates(false, window, cx))),
            )
            .child(
                Button::new("settings")
                    .label("Paramètres")
                    .toggled(self.settings_open)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.settings_open = !this.settings_open;
                        cx.notify();
                    })),
            )
    }

    fn render_details(&self, device: &Device, cx: &mut Context<Self>) -> impl IntoElement {
        let muted = cx.theme().muted_foreground;
        let hover = cx.theme().muted;
        // Un clic copie la valeur entière, même tronquée à l'affichage.
        let line = |label: &'static str, value: Option<String>| {
            let copied = value.clone().filter(|v| !v.is_empty());
            h_flex()
                .id(label)
                .gap_2()
                .text_sm()
                .rounded_sm()
                .child(div().w(px(90.)).flex_shrink_0().text_color(muted).child(label))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .child(copied.clone().unwrap_or_else(|| "—".into())),
                )
                .when_some(copied, |this, text| copyable(this, text, hover))
        };
        let services = device.endpoints.iter().map(|e| {
            let text = if e.name.is_empty() {
                e.port.to_string()
            } else {
                format!("{} {}", e.port, e.name)
            };
            let row = h_flex()
                .id(("service", usize::from(e.port)))
                .gap_2()
                .text_sm()
                .rounded_sm()
                .child(
                    div()
                        .w(px(50.))
                        .flex_shrink_0()
                        .text_color(muted)
                        .child(e.port.to_string()),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .when(!e.recognized, |this| this.text_color(muted))
                        .child(if e.name.is_empty() { "?".into() } else { e.name.clone() }),
                );
            copyable(row, text, hover)
        });
        let title = div()
            .id("title")
            .text_lg()
            .font_semibold()
            .truncate()
            .rounded_sm()
            .child(device.label());
        let everything = summary(device);
        // Un scan peut viser un autre équipement que celui affiché : le bouton est alors inactif.
        let port_button = Button::new("ports").small();
        let port_button = match &self.port_scan {
            Some(scan) if scan.device == device.key() => port_button.label(format!("Arrêter ({:.0} %)", scan.progress)),
            other => port_button
                .label("Scanner les ports")
                .disabled(other.is_some() || device.ip.is_none()),
        };
        let tabs = ["SSH", "SNMP", "HTTP"];
        v_flex()
            .size_full()
            .p_4()
            .gap_3()
            .child(
                h_flex()
                    .gap_2()
                    .child(div().flex_1().min_w_0().child(copyable(title, device.label(), hover)))
                    .child(
                        Button::new("copy-all")
                            .xsmall()
                            .ghost()
                            .label("Tout copier")
                            .on_click(move |_, window, cx| copy(everything.clone(), window, cx)),
                    ),
            )
            .child(
                v_flex()
                    .gap_1()
                    .child(line("Type", Some(device.type_label())))
                    .child(line("État", Some(device.status_text(now()))))
                    .child(line("Indice", device.clue.clone()))
                    .child(line("IP", device.ip.map(|ip| ip.to_string())))
                    .child(line("MAC", device.mac.map(|mac| mac.to_string())))
                    .child(line("Hôte", device.hostname.clone()))
                    .child(line("Fabricant", device.vendor.clone()))
                    // La liste des services, en dessous, donne déjà les ports.
                    .when(device.endpoints.is_empty(), |this| {
                        this.child(line("Ports", Some(device.ports_text())))
                    }),
            )
            .when(!device.endpoints.is_empty(), |this| {
                this.child(
                    v_flex()
                        .id("services")
                        .max_h(px(130.))
                        .flex_shrink_0()
                        .overflow_y_scroll()
                        .gap_1()
                        .children(services),
                )
            })
            .child(
                h_flex()
                    .gap_2()
                    .child(div().flex_1().child(Input::new(&self.name).small().aria_label("Nom")))
                    .child(
                        div()
                            .flex_1()
                            .child(Input::new(&self.hardware).small().aria_label("Matériel")),
                    )
                    .child(
                        Button::new("rename")
                            .small()
                            .label("Enregistrer")
                            .on_click(cx.listener(|this, _, window, cx| this.rename(window, cx))),
                    ),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(port_button.on_click(cx.listener(|this, _, window, cx| this.toggle_port_scan(window, cx))))
                    .child(
                        Button::new("wake")
                            .small()
                            .label("Allumer (WoL)")
                            .disabled(device.mac.is_none() || self.busy)
                            .on_click(cx.listener(|this, _, window, cx| this.wake(window, cx))),
                    )
                    .child(
                        Button::new("forget")
                            .small()
                            .ghost()
                            .label("Oublier")
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.edit_selected(window, cx, |inventory, i| {
                                    inventory.devices.remove(i);
                                });
                            })),
                    ),
            )
            .child(
                TabBar::new("actions")
                    .segmented()
                    .selected_index(self.tab)
                    .children(tabs.map(|label| Tab::new().label(label)))
                    .on_click(cx.listener(|this, index: &usize, _, cx| {
                        this.tab = *index;
                        cx.notify();
                    })),
            )
            .child(match self.tab {
                0 => self.render_ssh(cx).into_any_element(),
                1 => self.render_snmp(cx).into_any_element(),
                _ => self.render_http(cx).into_any_element(),
            })
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_sm()
                            .text_color(muted)
                            .truncate()
                            .child(self.output_title.clone()),
                    )
                    .child(
                        Button::new("copy-output")
                            .xsmall()
                            .ghost()
                            .label("Copier le résultat")
                            .on_click(cx.listener(|this, _, window, cx| {
                                let text = this.output.read(cx).value().to_string();
                                copy(text, window, cx);
                            })),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .min_h(px(80.))
                    .font_family(cx.theme().mono_font_family.clone())
                    .child(
                        Textarea::new(&self.output)
                            .readonly(true)
                            .h(relative(1.))
                            .aria_label("Résultat"),
                    ),
            )
    }

    fn render_ssh(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let user = Input::new(&self.ssh_user).small().aria_label("Utilisateur SSH");
        let port = Input::new(&self.ssh_port).small().aria_label("Port SSH");
        let password = Input::new(&self.ssh_password)
            .small()
            .mask_toggle()
            .aria_label("Mot de passe SSH");
        v_flex()
            .gap_2()
            .child(
                h_flex()
                    .gap_2()
                    .child(div().w(px(130.)).child(user))
                    .child(div().w(px(65.)).child(port))
                    .child(div().flex_1().child(password)),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        div()
                            .flex_1()
                            .child(Input::new(&self.ssh_command).small().aria_label("Commande SSH")),
                    )
                    .child(
                        Button::new("ssh-run")
                            .small()
                            .primary()
                            .label("Exécuter")
                            .disabled(self.busy)
                            .on_click(cx.listener(|this, _, window, cx| this.run_ssh(window, cx))),
                    ),
            )
            .child(
                h_flex()
                    .gap_1()
                    .flex_wrap()
                    .child(
                        Button::new("identify")
                            .xsmall()
                            .label("Identifier le matériel")
                            .tooltip("Lit le modèle exact par SSH, sans rien modifier")
                            .disabled(self.busy)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.prepare_ssh(ssh::HARDWARE_COMMAND.into(), true, window, cx)
                            })),
                    )
                    .children(SSH_PRESETS.map(|(label, command)| {
                        // Remplit seulement le champ : l'utilisateur relit avant d'exécuter.
                        Button::new(label).xsmall().outline().label(label).on_click(cx.listener(
                            move |this, _, window, cx| {
                                this.ssh_command.update(cx, |s, cx| s.set_value(command, window, cx));
                            },
                        ))
                    })),
            )
    }

    fn render_snmp(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let button = |id: &'static str, label: &'static str| Button::new(id).small().label(label).disabled(self.busy);
        v_flex()
            .gap_2()
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        div().w(px(130.)).child(
                            Input::new(&self.community)
                                .small()
                                .mask_toggle()
                                .aria_label("Communauté SNMP"),
                        ),
                    )
                    .child(div().flex_1().child(Input::new(&self.oid).small().aria_label("OID"))),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        button("snmp-info", "Identité")
                            .primary()
                            .on_click(cx.listener(|this, _, window, cx| this.snmp_info(window, cx))),
                    )
                    .child(
                        button("snmp-get", "Lire")
                            .on_click(cx.listener(|this, _, window, cx| this.snmp_read(false, window, cx))),
                    )
                    .child(
                        button("snmp-walk", "Parcourir")
                            .on_click(cx.listener(|this, _, window, cx| this.snmp_read(true, window, cx))),
                    ),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        div()
                            .flex_1()
                            .child(Input::new(&self.set_value).small().aria_label("Valeur à écrire")),
                    )
                    .child(
                        button("snmp-set", "Écrire…")
                            .danger()
                            .on_click(cx.listener(|this, _, window, cx| this.snmp_set(window, cx))),
                    ),
            )
    }

    fn render_http(&self, cx: &mut Context<Self>) -> impl IntoElement {
        v_flex()
            .gap_2()
            .child(
                h_flex()
                    .gap_2()
                    .child(div().w(px(100.)).child(Select::new(&self.method).small()))
                    .child(div().flex_1().child(Input::new(&self.url).small().aria_label("URL")))
                    .child(
                        Button::new("http-send")
                            .small()
                            .primary()
                            .label("Envoyer")
                            .disabled(self.busy)
                            .on_click(cx.listener(|this, _, window, cx| this.send_http(window, cx))),
                    ),
            )
            .child(Input::new(&self.header).small().mask_toggle().aria_label("En-tête"))
            .child(Input::new(&self.body).small().aria_label("Corps"))
            .child(
                Checkbox::new("insecure")
                    .label("Accepter un certificat auto-signé")
                    .checked(self.insecure)
                    .on_click(cx.listener(|this, checked: &bool, _, cx| {
                        this.insecure = *checked;
                        cx.notify();
                    })),
            )
    }
}

impl Render for NetApp {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let selected = self.selected.clone();
        v_flex()
            .size_full()
            .bg(cx.theme().background)
            .text_color(cx.theme().foreground)
            .child(self.render_toolbar(cx))
            .when(self.settings_open, |this| this.child(self.render_settings(cx)))
            .when(!self.settings_open, |this| {
                this.child(
                    h_flex()
                        .flex_1()
                        .min_h_0()
                        .items_start()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .h_full()
                                .child(DataTable::new(&self.table).bordered(false)),
                        )
                        .child(
                            div()
                                .w(px(460.))
                                .flex_shrink_0()
                                .h_full()
                                .border_l_1()
                                .border_color(cx.theme().border)
                                .child(match &selected {
                                    Some(device) => self.render_details(device, cx).into_any_element(),
                                    None => h_flex()
                                        .size_full()
                                        .justify_center()
                                        .text_color(cx.theme().muted_foreground)
                                        .child("Sélectionnez un équipement")
                                        .into_any_element(),
                                }),
                        ),
                )
            })
    }
}

fn apply_appearance(appearance: Appearance, window: &mut Window, cx: &mut App) {
    match appearance {
        Appearance::System => Theme::sync_system_appearance(Some(window), cx),
        Appearance::Light => Theme::change(ThemeMode::Light, Some(window), cx),
        Appearance::Dark => Theme::change(ThemeMode::Dark, Some(window), cx),
    }
}

/// Secondes Unix.
fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn copy(text: String, window: &mut Window, cx: &mut App) {
    if text.is_empty() {
        return;
    }
    cx.write_to_clipboard(ClipboardItem::new_string(text));
    window.push_notification(Notification::success("Copié"), cx);
}

/// Rend un élément cliquable pour copier `text`.
fn copyable(element: Stateful<Div>, text: String, hover: Hsla) -> Stateful<Div> {
    element
        .cursor_pointer()
        .hover(move |style| style.bg(hover))
        .tooltip(|window, cx| Tooltip::new("Cliquer pour copier").build(window, cx))
        .on_click(move |_, window, cx| copy(text.clone(), window, cx))
}

/// Fiche complète en texte, pour « Tout copier ».
fn summary(device: &Device) -> String {
    let mut lines = vec![
        format!("Nom : {}", device.label()),
        format!("Type : {}", device.type_label()),
        format!("État : {}", device.status_text(now())),
    ];
    let mut add = |label: &str, value: Option<String>| {
        if let Some(value) = value {
            lines.push(format!("{label} : {value}"));
        }
    };
    add("Indice", device.clue.clone());
    add("IP", device.ip.map(|ip| ip.to_string()));
    add("MAC", device.mac.map(|mac| mac.to_string()));
    add("Hôte", device.hostname.clone());
    add("Fabricant", device.vendor.clone());
    add("Ports", Some(device.ports_text()).filter(|p| !p.is_empty()));
    let services = device.endpoints.iter().filter(|e| !e.name.is_empty());
    lines.extend(services.map(|e| format!("  {} {}", e.port, e.name)));
    lines.join("\n")
}

fn ports_text(ports: &[Endpoint]) -> String {
    if ports.is_empty() {
        return "Aucun port TCP ouvert.".into();
    }
    let lines: Vec<_> = ports.iter().map(|e| format!("{:<6} {}", e.port, e.name)).collect();
    lines.join("\n")
}

fn rows_text(rows: Vec<Row>) -> String {
    if rows.is_empty() {
        return "Aucune donnée.".into();
    }
    rows.iter()
        .map(|r| format!("{} = {}", r.oid, r.value))
        .collect::<Vec<_>>()
        .join("\n")
}
