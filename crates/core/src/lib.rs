//! Cœur de netutil : découverte, inventaire et pilotage d'équipements réseau.
//! Indépendant de toute interface ; la CLI et l'interface GPUI l'utilisent.

pub mod device;
pub mod http;
pub mod identify;
pub mod inventory;
pub mod net;
pub mod scan;
pub mod snmp;
pub mod ssh;
pub mod wol;

pub use device::{Device, DeviceKind, Mac};
pub use inventory::Inventory;
