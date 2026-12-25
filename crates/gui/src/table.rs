use gpui_kit::component::{
    ActiveTheme as _, h_flex,
    table::{Column, ColumnSort, TableDelegate, TableState},
};
use gpui_kit::prelude::*;
use gpui_kit::*;
use netutil_core::Device;

const COLUMNS: [(&str, &str, f32); 6] = [
    ("name", "Nom", 170.),
    ("ip", "Adresse IP", 130.),
    ("kind", "Équipement", 210.),
    ("vendor", "Fabricant", 180.),
    ("mac", "MAC", 150.),
    ("ports", "Services et ports", 300.),
];

#[derive(Default)]
pub struct DeviceTable {
    devices: Vec<Device>,
    pub rows: Vec<Device>,
    filter: String,
    sort: Option<(usize, bool)>,
}

impl DeviceTable {
    pub fn set_devices(&mut self, devices: Vec<Device>) {
        self.devices = devices;
        self.rebuild();
    }

    pub fn set_filter(&mut self, filter: &str) {
        self.filter = filter.trim().to_lowercase();
        self.rebuild();
    }

    pub fn total(&self) -> usize {
        self.devices.len()
    }

    fn rebuild(&mut self) {
        self.rows = self
            .devices
            .iter()
            .filter(|d| (0..COLUMNS.len()).any(|col| text(d, col).to_lowercase().contains(&self.filter)))
            .cloned()
            .collect();
        if let Some((col, descending)) = self.sort {
            // Les adresses se trient par valeur, pas par texte (.9 avant .10).
            if col == 1 {
                self.rows.sort_by_key(|d| (d.ip.is_none(), d.ip));
            } else {
                self.rows.sort_by_cached_key(|d| text(d, col).to_lowercase());
            }
            if descending {
                self.rows.reverse();
            }
        }
        // Tri stable : les équipements hors ligne restent en bas, quel que soit l'ordre choisi.
        self.rows.sort_by_key(|d| d.offline);
    }
}

fn text(device: &Device, col: usize) -> String {
    match col {
        0 => device.label(),
        1 => device.ip.map(|ip| ip.to_string()).unwrap_or_else(|| "—".into()),
        2 => device.type_label(),
        3 => device.vendor.clone().unwrap_or_else(|| "—".into()),
        4 => device.mac.map(|mac| mac.to_string()).unwrap_or_else(|| "—".into()),
        _ => match device.services_text() {
            services if services.is_empty() => device.ports_text(),
            services => format!("{services} · {}", device.ports_text()),
        },
    }
}

impl TableDelegate for DeviceTable {
    fn columns_count(&self, _: &App) -> usize {
        COLUMNS.len()
    }

    fn rows_count(&self, _: &App) -> usize {
        self.rows.len()
    }

    fn column(&self, col: usize, _: &App) -> Column {
        let (key, name, width) = COLUMNS[col];
        Column::new(key, name).width(px(width)).sortable()
    }

    fn perform_sort(&mut self, col: usize, sort: ColumnSort, _: &mut Window, cx: &mut Context<TableState<Self>>) {
        self.sort = match sort {
            ColumnSort::Ascending => Some((col, false)),
            ColumnSort::Descending => Some((col, true)),
            _ => None,
        };
        self.rebuild();
        cx.notify();
    }

    fn cell_label(&self, row: usize, col: usize, _: &App) -> Option<SharedString> {
        Some(text(self.rows.get(row)?, col).into())
    }

    fn render_tr(&mut self, row: usize, _: &mut Window, _: &mut Context<TableState<Self>>) -> Stateful<Div> {
        let offline = self.rows.get(row).is_some_and(|d| d.offline);
        div().id(("row", row)).when(offline, |this| this.opacity(0.45))
    }

    fn render_td(
        &mut self,
        row: usize,
        col: usize,
        _: &mut Window,
        _: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        div().truncate().children(self.rows.get(row).map(|d| text(d, col)))
    }

    fn render_empty(&mut self, _: &mut Window, cx: &mut Context<TableState<Self>>) -> impl IntoElement {
        h_flex()
            .size_full()
            .justify_center()
            .text_color(cx.theme().muted_foreground)
            .child(if self.devices.is_empty() {
                "Aucun équipement connu. Lancez un scan."
            } else {
                "Aucun équipement ne correspond au filtre."
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netutil_core::DeviceKind;

    #[::core::prelude::v1::test]
    fn filters_and_sorts_addresses_by_value() {
        let device = |ip: &str| Device {
            ip: Some(ip.parse().unwrap()),
            mac: None,
            hostname: None,
            name: None,
            vendor: None,
            kind: DeviceKind::Unknown,
            model: None,
            clue: None,
            ports: vec![],
            endpoints: vec![],
            hardware: None,
            last_seen: 0,
            offline: false,
        };
        let mut table = DeviceTable {
            sort: Some((1, false)),
            ..Default::default()
        };
        table.set_devices(vec![device("10.0.0.10"), device("10.0.0.9"), device("10.0.1.1")]);
        let ips = |t: &DeviceTable| t.rows.iter().map(|d| text(d, 1)).collect::<Vec<_>>();
        assert_eq!(ips(&table), ["10.0.0.9", "10.0.0.10", "10.0.1.1"]);
        // Hors ligne : en bas, dans les deux sens de tri.
        table.devices[1].offline = true;
        for (descending, expected) in [
            (false, ["10.0.0.10", "10.0.1.1", "10.0.0.9"]),
            (true, ["10.0.1.1", "10.0.0.10", "10.0.0.9"]),
        ] {
            table.sort = Some((1, descending));
            table.rebuild();
            assert_eq!(ips(&table), expected);
        }
        table.devices[1].offline = false;
        table.sort = Some((1, false));
        table.set_filter("10.0.0.");
        assert_eq!(ips(&table), ["10.0.0.9", "10.0.0.10"]);
        assert_eq!(table.total(), 3);
    }
}
