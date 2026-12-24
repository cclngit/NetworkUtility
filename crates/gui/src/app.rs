use std::{future::Future, time::Duration};

use anyhow::{Context as _, Result};
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, IndexPath, Sizable as _, StyledExt as _, WindowExt as _,
    button::{Button, ButtonVariants as _},
    checkbox::Checkbox,
    h_flex,
    input::{Input, InputEvent, InputState, Textarea, TextareaState},
    notification::Notification,
    select::{Select, SelectState},
    tab::{Tab, TabBar},
    table::{DataTable, TableEvent, TableState},
    v_flex,
};
use gpui_kit::prelude::*;
use gpui_kit::*;
use netutil_core::{
    Device, Inventory,
    http::{self, HttpRequest},
    identify, net,
    scan::{self, Progress, ScanOptions},
    snmp::{self, Row, SetValue, SnmpTarget},
    ssh::{self, SshTarget},
    wol,
};
use tokio::{runtime::Handle, sync::mpsc, task::AbortHandle};

use crate::table::{DeviceTable, key};

const METHODS: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];
const SSH_PRESETS: [(&str, &str); 4] = [
    ("Uptime", "uptime"),
    ("Config Cisco", "show running-config"),
    ("Export MikroTik", "/export"),
    ("Redémarrer (Linux)", "sudo -n reboot"),
];

/// Scan de tous les ports d'un équipement, en cours.
struct PortScan {
    device: String,
    progress: f32,
    abort: AbortHandle,
}

pub struct NetApp {
    runtime: Handle,
    table: Entity<TableState<DeviceTable>>,
    selected: Option<Device>,
    tab: usize,
    network: Entity<InputState>,
    filter: Entity<InputState>,
    name: Entity<InputState>,
    ssh_user: Entity<InputState>,
    ssh_command: Entity<InputState>,
    community: Entity<InputState>,
    oid: Entity<InputState>,
    set_value: Entity<InputState>,
    method: Entity<SelectState<Vec<&'static str>>>,
    url: Entity<InputState>,
    header: Entity<InputState>,
    body: Entity<InputState>,
    insecure: bool,
    output: Entity<TextareaState>,
    output_title: SharedString,
    scanning: Option<Progress>,
    port_scan: Option<PortScan>,
    /// Une seule action à la fois, pour que le résultat affiché soit sans ambiguïté.
    busy: bool,
    _subscriptions: Vec<Subscription>,
}

impl NetApp {
    pub fn new(runtime: Handle, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let mut input = |placeholder: &'static str, value: String| {
            cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(placeholder)
                    .default_value(value)
            })
        };
        let network = input(
            "192.168.1.0/24",
            net::default_network().map(|n| n.to_string()).unwrap_or_default(),
        );
        let filter = input("Filtrer…", String::new());
        let name = input("Nom de l'équipement", String::new());
        let ssh_user = input("Utilisateur", String::new());
        let ssh_command = input("Commande", String::new());
        let community = input("Communauté", "public".into());
        let oid = input("OID", "1.3.6.1.2.1.1".into());
        let set_value = input("s:texte, i:1, u:1 ou a:10.0.0.1", String::new());
        let url = input("http://…", String::new());
        let header = input("Authorization: Bearer …", String::new());
        let body = input("Corps de la requête", String::new());
        community.update(cx, |state, cx| state.set_masked(true, window, cx));
        header.update(cx, |state, cx| state.set_masked(true, window, cx));

        let method = cx.new(|cx| SelectState::new(METHODS.to_vec(), Some(IndexPath::default()), window, cx));
        let output = cx.new(|cx| TextareaState::new(window, cx));
        let table = cx.new(|cx| TableState::new(DeviceTable::default(), window, cx).col_movable(false));

        let subscriptions = vec![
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
            ssh_user,
            ssh_command,
            community,
            oid,
            set_value,
            method,
            url,
            header,
            body,
            insecure: false,
            output,
            output_title: "Résultat".into(),
            scanning: None,
            port_scan: None,
            busy: false,
            _subscriptions: subscriptions,
        };
        match Inventory::load() {
            Ok(inventory) => app.show_inventory(inventory, cx),
            Err(e) => app.show_output("Inventaire".into(), format!("Erreur : {e:#}"), window, cx),
        }
        app
    }

    // --- Inventaire et sélection ---

    fn show_inventory(&mut self, inventory: Inventory, cx: &mut Context<Self>) {
        if let Some(current) = &self.selected {
            let id = key(current);
            // Une MAC découverte après coup change la clé : l'IP sert alors de repli.
            self.selected = inventory
                .devices
                .iter()
                .find(|d| key(d) == id)
                .or_else(|| {
                    inventory
                        .devices
                        .iter()
                        .find(|d| current.mac.is_none() && d.ip == current.ip)
                })
                .cloned();
        }
        self.table
            .update(cx, |table, _| table.delegate_mut().set_devices(inventory.devices));
        self.sync_selection(cx);
    }

    /// Les lignes ont bougé : replace la surbrillance sur l'équipement choisi.
    fn sync_selection(&mut self, cx: &mut Context<Self>) {
        let id = self.selected.as_ref().map(key);
        self.table.update(cx, |table, cx| {
            let row = table.delegate().rows.iter().position(|d| Some(key(d)) == id);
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
        if device.as_ref().map(key) == self.selected.as_ref().map(key) {
            return;
        }
        let name = device.as_ref().and_then(|d| d.name.clone()).unwrap_or_default();
        let url = device.as_ref().and_then(|d| Some(identify::web_url(d.ip?, &d.ports)));
        self.name.update(cx, |s, cx| s.set_value(name, window, cx));
        self.url
            .update(cx, |s, cx| s.set_value(url.unwrap_or_default(), window, cx));
        // Un jeton saisi pour un équipement ne doit pas partir vers le suivant.
        self.header.update(cx, |s, cx| s.set_value("", window, cx));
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
        let id = key(device);
        let result = Inventory::edit(|inventory| {
            let index = inventory.find(&id)?.context("équipement absent de l'inventaire")?;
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
        self.edit_selected(window, cx, |inventory, i| {
            inventory.devices[i].name = (!name.is_empty()).then_some(name);
        });
    }

    // --- Actions réseau ---

    fn scan(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.scanning.is_some() {
            return;
        }
        let network = match net::parse_network(&self.network.read(cx).value()) {
            Ok(network) => network,
            Err(e) => return window.push_notification(Notification::error(e.to_string()), cx),
        };
        self.scanning = Some(Progress {
            phase: "Découverte",
            done: 0,
            total: 0,
        });
        cx.notify();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let task = self.runtime.spawn(scan::scan(ScanOptions::new(network), Some(tx)));
        cx.spawn_in(window, async move |this, cx| {
            while let Some(progress) = rx.recv().await {
                this.update(cx, |this, cx| {
                    this.scanning = Some(progress);
                    cx.notify();
                })?;
            }
            let result = task.await.map_err(anyhow::Error::from).and_then(|r| r);
            this.update_in(cx, |this, window, cx| {
                this.scanning = None;
                let count = result.as_ref().map_or(0, Vec::len);
                let merged = result.and_then(|devices| {
                    Inventory::edit(|inventory| {
                        inventory.merge(devices, scan::DEFAULT_PORTS);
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
                cx.notify();
            })
        })
        .detach_and_log_err(cx);
    }

    /// Lance le scan de tous les ports de l'équipement choisi, ou arrête celui qui tourne.
    fn toggle_port_scan(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(scan) = &self.port_scan {
            scan.abort.abort();
            return;
        }
        let Some(device) = &self.selected else { return };
        let Some(ip) = device.ip else { return };
        let (id, label) = (key(device), device.label());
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
                        if let Some(i) = inventory.find(&id)? {
                            inventory.devices[i].ports = ports.clone();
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
                        if !this.busy && this.selected.as_ref().map(key) == Some(id) {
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
                let text = result.unwrap_or_else(|e| format!("Erreur : {e:#}"));
                this.show_output(title, text, window, cx);
            })
        })
        .detach_and_log_err(cx);
    }

    fn show_output(&mut self, title: String, text: String, window: &mut Window, cx: &mut Context<Self>) {
        self.output_title = title.into();
        self.output.update(cx, |state, cx| state.set_value(text, window, cx));
        cx.notify();
    }

    /// Demande confirmation avant une action qui modifie l'équipement.
    fn confirm(
        &self,
        question: String,
        window: &mut Window,
        cx: &mut Context<Self>,
        action: impl Fn(&mut Self, &mut Window, &mut Context<Self>) + Clone + 'static,
    ) {
        let this = cx.entity();
        window.open_alert_dialog(cx, move |dialog, _, _| {
            let (this, action) = (this.clone(), action.clone());
            dialog
                .title("Modifier l'équipement ?")
                .description(question.clone())
                .confirm()
                .ok_text("Confirmer")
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
        let Some((label, host)) = self.selected_host() else {
            return;
        };
        if command.is_empty() || self.busy {
            return;
        }
        let user = self.ssh_user.read(cx).value().trim().to_owned();
        let target = SshTarget {
            host,
            user: Some(user),
            port: None,
        };
        let start = move |this: &mut Self, window: &mut Window, cx: &mut Context<Self>| {
            let (target, command) = (target.clone(), command.clone());
            this.run_action(format!("{label} · {command}"), window, cx, async move {
                let out = ssh::run(&target, &command, Duration::from_secs(60)).await?;
                let mut text = out.stdout;
                if !out.stderr.trim().is_empty() {
                    text = format!("{text}\n[stderr]\n{}", out.stderr);
                }
                if out.code != Some(0) {
                    text = format!(
                        "{text}\n[code de sortie : {}]",
                        out.code.map_or("signal".into(), |c| c.to_string())
                    );
                }
                Ok(if text.trim().is_empty() {
                    "(aucune sortie)".into()
                } else {
                    text
                })
            });
        };
        let command = self.ssh_command.read(cx).value().to_lowercase();
        let risky = ["reboot", "reload", "shutdown", "poweroff", "halt", "reset", "erase"];
        if risky.iter().any(|word| command.contains(word)) {
            let label = self.selected.as_ref().map(Device::label).unwrap_or_default();
            self.confirm(format!("Exécuter « {command} » sur {label} ?"), window, cx, start);
        } else {
            start(self, window, cx);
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
            format!("Écrire « {text} » dans {oid} sur {label} ?"),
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
            self.confirm(question, window, cx, start);
        } else {
            start(self, window, cx);
        }
    }

    // --- Rendu ---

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
                    .w(px(190.))
                    .child(Input::new(&self.network).aria_label("Réseau à scanner")),
            )
            .child(
                Button::new("scan")
                    .primary()
                    .label("Scanner")
                    .loading(self.scanning.is_some())
                    .on_click(cx.listener(|this, _, window, cx| this.scan(window, cx))),
            )
            .child(
                div()
                    .flex_1()
                    .text_sm()
                    .text_color(cx.theme().muted_foreground)
                    .child(status),
            )
            .child(
                div()
                    .w(px(240.))
                    .child(Input::new(&self.filter).cleanable(true).aria_label("Filtre")),
            )
    }

    fn render_details(&self, device: &Device, cx: &mut Context<Self>) -> impl IntoElement {
        let muted = cx.theme().muted_foreground;
        let line = |label: &'static str, value: String| {
            h_flex()
                .gap_2()
                .text_sm()
                .child(div().w(px(90.)).flex_shrink_0().text_color(muted).child(label))
                .child(div().flex_1().min_w_0().truncate().child(value))
        };
        // Un scan peut viser un autre équipement que celui affiché : le bouton est alors inactif.
        let port_button = Button::new("ports").small();
        let port_button = match &self.port_scan {
            Some(scan) if scan.device == key(device) => port_button.label(format!("Arrêter ({:.0} %)", scan.progress)),
            other => port_button
                .label("Scanner les ports")
                .disabled(other.is_some() || device.ip.is_none()),
        };
        let or_dash = |value: Option<String>| value.unwrap_or_else(|| "—".into());
        let tabs = ["SSH", "SNMP", "HTTP"];
        v_flex()
            .size_full()
            .p_4()
            .gap_3()
            .child(div().text_lg().font_semibold().truncate().child(device.label()))
            .child(
                v_flex()
                    .gap_1()
                    .child(line("Type", device.type_label().to_owned()))
                    .child(line("Indice", or_dash(device.clue.clone())))
                    .child(line("IP", or_dash(device.ip.map(|ip| ip.to_string()))))
                    .child(line("MAC", or_dash(device.mac.map(|mac| mac.to_string()))))
                    .child(line("Hôte", or_dash(device.hostname.clone())))
                    .child(line("Fabricant", or_dash(device.vendor.clone())))
                    .child(line("Ports", device.ports_text())),
            )
            .child(
                h_flex()
                    .gap_2()
                    .child(div().flex_1().child(Input::new(&self.name).small().aria_label("Nom")))
                    .child(
                        Button::new("rename")
                            .small()
                            .label("Renommer")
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
                div()
                    .text_sm()
                    .text_color(muted)
                    .truncate()
                    .child(self.output_title.clone()),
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
        v_flex()
            .gap_2()
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        div()
                            .w(px(120.))
                            .child(Input::new(&self.ssh_user).small().aria_label("Utilisateur SSH")),
                    )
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
            .child(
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
    }
}

fn ports_text(ports: &[u16]) -> String {
    if ports.is_empty() {
        return "Aucun port TCP ouvert.".into();
    }
    let lines: Vec<_> = ports
        .iter()
        .map(|p| format!("{p:<6} {}", scan::service_name(*p)))
        .collect();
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
