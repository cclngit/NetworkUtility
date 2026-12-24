//! Cœur de netutil : découverte, inventaire et pilotage d'équipements réseau.
//! Indépendant de toute interface ; la CLI et l'interface GPUI l'utilisent.

mod catalog;
pub mod device;
pub mod dns;
mod hints;
pub mod http;
pub mod identify;
pub mod inventory;
pub mod mdns;
pub mod net;
pub mod scan;
pub mod services;
pub mod settings;
pub mod snmp;
pub mod ssh;
pub mod update;
pub mod windows;
pub mod wol;

pub use device::{Device, DeviceKind, Endpoint, Key, Mac};
pub use inventory::Inventory;
pub use net::IpRange;
pub use settings::Settings;
