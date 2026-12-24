//! Catalogue des services testés par le scan réseau : équipements courants, homelab et outils IA.

use std::collections::BTreeSet;

use crate::catalog::{APPS, CATALOG};
use Web::{Http, Https, No};

/// Protocole web attendu. Les ports `No` ne reçoivent jamais de requête HTTP : une imprimante,
/// par exemple, imprimerait celle envoyée sur son port 9100.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Web {
    No,
    Http,
    Https,
}

pub struct Service {
    pub port: u16,
    /// Usage habituel du port ; rien ne garantit que ce soit lui qui réponde.
    pub name: &'static str,
    pub web: Web,
}

pub(crate) const fn s(port: u16, name: &'static str, web: Web) -> Service {
    Service { port, name, web }
}

/// Les premiers ports web de la liste servent aussi à proposer l'URL d'un équipement.
pub const SERVICES: &[Service] = &[
    // Interfaces d'administration
    s(80, "HTTP", Http),
    s(443, "HTTPS", Https),
    s(8006, "Proxmox VE", Https),
    s(8007, "Proxmox Backup Server", Https),
    s(8123, "Home Assistant", Http),
    s(8080, "HTTP, Open WebUI, LocalAI…", Http),
    s(8443, "HTTPS", Https),
    s(5001, "Synology DSM", Https),
    s(5000, "Synology DSM, Frigate, AirPlay", Http),
    // Système et réseau
    s(21, "FTP", No),
    s(22, "SSH", No),
    s(23, "Telnet", No),
    s(53, "DNS", No),
    s(139, "Partage de fichiers (SMB)", No),
    s(445, "Partage de fichiers (SMB)", No),
    s(515, "Impression", No),
    s(548, "Partage Apple (AFP)", No),
    s(554, "Vidéo (RTSP)", No),
    s(631, "Impression (IPP)", No),
    s(2049, "NFS", No),
    s(3389, "Bureau à distance (RDP)", No),
    s(5900, "VNC", No),
    s(8291, "MikroTik WinBox", No),
    s(8728, "API MikroTik", No),
    s(9100, "Impression, Node Exporter", No),
    s(62078, "Synchronisation Apple", No),
    // Téléphones, PC Windows, téléviseurs et consoles
    s(135, "RPC Windows", No),
    s(5357, "Découverte Windows (WSD)", No),
    s(7680, "Mises à jour Windows", No),
    s(5555, "Débogage Android (ADB)", No),
    s(6466, "Télécommande Android TV", No),
    s(8001, "HTTP, Samsung TV", Http),
    s(8060, "Roku", Http),
    s(1925, "Téléviseur Philips", No),
    s(9295, "PlayStation (lecture à distance)", No),
    s(5060, "Téléphonie (SIP)", No),
    s(7000, "AirPlay", No),
    // Multimédia et domotique
    s(1400, "Sonos", No),
    s(1883, "MQTT", No),
    s(1880, "Node-RED", Http),
    s(6052, "ESPHome", Http),
    s(8008, "Google Cast", No),
    s(8009, "Google Cast", No),
    s(8096, "Jellyfin, Emby", Http),
    s(8971, "Frigate", Https),
    s(2283, "Immich", Http),
    s(4533, "Navidrome", Http),
    s(5055, "Overseerr, Jellyseerr", Http),
    s(6767, "Bazarr", Http),
    s(7878, "Radarr", Http),
    s(8083, "Calibre-Web", Http),
    s(8112, "Deluge", Http),
    s(8686, "Lidarr", Http),
    s(8989, "Sonarr", Http),
    s(9091, "Transmission, Authelia", Http),
    s(9696, "Prowlarr", Http),
    s(13378, "Audiobookshelf", Http),
    s(32400, "Plex", Http),
    // Homelab : administration, supervision, développement
    s(81, "Nginx Proxy Manager", Http),
    s(2375, "API Docker", No),
    s(3000, "Grafana, Gitea, Open WebUI, AutoGPT…", Http),
    s(3001, "Uptime Kuma, AnythingLLM", Http),
    s(6443, "API Kubernetes", No),
    s(7575, "Homarr", Http),
    s(8081, "HTTP", Http),
    s(8088, "HTTP, QwenPaw", Http),
    s(8090, "Beszel", Http),
    s(8200, "HashiCorp Vault", Http),
    s(8384, "Syncthing", Http),
    s(9000, "Portainer, MinIO, Authentik", Http),
    s(9001, "MinIO", Http),
    s(9090, "Prometheus, Cockpit, InvokeAI", Http),
    s(9443, "Portainer", Https),
    s(9999, "UGREEN NAS (UGOS)", Http),
    s(10000, "Webmin", Https),
    s(19999, "Netdata", Http),
    s(51821, "wg-easy (WireGuard)", Http),
    s(61208, "Glances", Http),
    // Bases de données
    s(3306, "MySQL, MariaDB", No),
    s(5432, "PostgreSQL", No),
    s(5601, "Kibana", Http),
    s(6379, "Redis", No),
    s(7474, "Neo4j", Http),
    s(8086, "InfluxDB", No),
    s(9200, "Elasticsearch", Http),
    s(27017, "MongoDB", No),
    // Modèles et agents IA
    s(1234, "LM Studio", Http),
    s(3100, "Paperclip, Loki", Http),
    s(3080, "LibreChat, DeepSeek Harness", Http),
    s(4000, "LiteLLM", Http),
    s(4096, "OpenCode", Http),
    s(5678, "n8n", Http),
    s(6006, "TensorBoard", Http),
    s(6333, "Qdrant", Http),
    s(7860, "Gradio, Stable Diffusion, Langflow", Http),
    s(8000, "vLLM, OpenHands, ChromaDB", Http),
    s(8188, "ComfyUI", Http),
    s(8265, "Ray", Http),
    s(8283, "Letta", Http),
    s(8501, "Streamlit", Http),
    s(8888, "Jupyter, SearXNG, Hindsight", Http),
    s(11434, "Ollama", Http),
    s(18789, "OpenClaw", Http),
    s(19530, "Milvus", No),
];

/// Ports connus seulement pour leur nom, hors du scan réseau.
const OTHER_NAMES: &[(u16, &str)] = &[
    (25, "SMTP"),
    (110, "POP3"),
    (111, "RPC"),
    (143, "IMAP"),
    (389, "LDAP"),
    (465, "SMTP"),
    (587, "SMTP"),
    (636, "LDAP"),
    (993, "IMAP"),
    (995, "POP3"),
    (2376, "API Docker"),
    (3128, "Proxy"),
    (5985, "WinRM"),
    (5986, "WinRM"),
    (8729, "API MikroTik"),
    (8883, "MQTT"),
];

/// Services testés par le scan réseau, les plus courants d'abord.
pub fn all() -> impl Iterator<Item = &'static Service> {
    SERVICES.iter().chain(CATALOG)
}

/// Application du catalogue dont le nom forme une partie entière du titre (« Homebox | Accueil »).
pub fn app_in_title(title: &str) -> Option<&'static str> {
    let plain = |text: &str| -> String {
        let kept = text.chars().filter(|c| c.is_alphanumeric());
        kept.flat_map(char::to_lowercase).collect()
    };
    let parts: Vec<_> = [title]
        .into_iter()
        .chain(title.split(['|', '·', '•', '–', '—', ':']))
        .chain(title.split(" - "))
        .map(plain)
        .collect();
    APPS.iter().find(|app| parts.contains(&plain(app))).copied()
}

pub fn default_ports() -> Vec<u16> {
    all().map(|s| s.port).collect()
}

pub fn name(port: u16) -> &'static str {
    let known = all().find(|s| s.port == port).map(|s| s.name);
    known
        .or(OTHER_NAMES.iter().find(|(p, _)| *p == port).map(|(_, name)| *name))
        .unwrap_or_default()
}

/// Lit une liste de ports : `8081, 9000-9010`.
pub fn parse_ports(text: &str) -> anyhow::Result<Vec<u16>> {
    let mut ports = BTreeSet::new();
    for part in text.split([',', ' ', ';']).filter(|p| !p.is_empty()) {
        let (first, last) = part.split_once('-').unwrap_or((part, part));
        match (first.parse::<u16>(), last.parse::<u16>()) {
            (Ok(a), Ok(b)) if a > 0 && a <= b => ports.extend(a..=b),
            _ => anyhow::bail!("port invalide : « {part} » (exemple : 8081, 9000-9010)"),
        }
    }
    Ok(ports.into_iter().collect())
}

/// Logiciels reconnus dans la page d'accueil (mots entiers, en minuscules).
/// Le booléen distingue les outils IA.
pub const SOFTWARE: &[(&str, &str, bool)] = &[
    ("ollama is running", "Ollama", true),
    ("open webui", "Open WebUI", true),
    ("comfyui", "ComfyUI", true),
    ("stable diffusion", "Stable Diffusion", true),
    ("langflow", "Langflow", true),
    ("flowise", "Flowise", true),
    ("dify", "Dify", true),
    ("anythingllm", "AnythingLLM", true),
    ("librechat", "LibreChat", true),
    ("litellm", "LiteLLM", true),
    ("llama.cpp", "llama.cpp", true),
    ("openclaw", "OpenClaw", true),
    ("paperclip", "Paperclip", true),
    ("opencode", "OpenCode", true),
    ("hermes agent", "Hermes Agent", true),
    ("dsh local build", "DeepSeek Harness", true),
    ("openhands", "OpenHands", true),
    ("deerflow", "DeerFlow", true),
    ("autogpt", "AutoGPT", true),
    ("agent zero", "Agent Zero", true),
    ("astrbot", "AstrBot", true),
    ("nanobot", "nanobot", true),
    ("ragflow", "RAGFlow", true),
    ("crawl4ai", "Crawl4AI", true),
    ("firecrawl", "Firecrawl", true),
    ("khoj", "Khoj", true),
    ("lobehub", "LobeHub", true),
    ("lobechat", "LobeHub", true),
    ("localai", "LocalAI", true),
    ("invoke workbench", "InvokeAI", true),
    ("koboldcpp", "KoboldCpp", true),
    ("xinference", "Xinference", true),
    ("letta", "Letta", true),
    ("qdrant", "Qdrant", true),
    ("tensorboard", "TensorBoard", true),
    ("ray dashboard", "Ray", true),
    ("jupyter", "Jupyter", true),
    ("jupyterlab", "Jupyter", true),
    ("gradio", "Gradio", true),
    ("n8n.io", "n8n", false),
    ("n8n", "n8n", false),
    ("node-red", "Node-RED", false),
    ("esphome", "ESPHome", false),
    ("zigbee2mqtt", "Zigbee2MQTT", false),
    ("frigate", "Frigate", false),
    ("jellyfin", "Jellyfin", false),
    ("emby", "Emby", false),
    ("plex", "Plex", false),
    ("immich", "Immich", false),
    ("navidrome", "Navidrome", false),
    ("audiobookshelf", "Audiobookshelf", false),
    ("calibre-web", "Calibre-Web", false),
    ("overseerr", "Overseerr", false),
    ("jellyseerr", "Jellyseerr", false),
    ("sonarr", "Sonarr", false),
    ("radarr", "Radarr", false),
    ("lidarr", "Lidarr", false),
    ("bazarr", "Bazarr", false),
    ("prowlarr", "Prowlarr", false),
    ("qbittorrent", "qBittorrent", false),
    ("transmission", "Transmission", false),
    ("deluge", "Deluge", false),
    ("portainer", "Portainer", false),
    ("nginx proxy manager", "Nginx Proxy Manager", false),
    ("traefik", "Traefik", false),
    ("adguard home", "AdGuard Home", false),
    ("wireguard", "WireGuard", false),
    ("authentik", "Authentik", false),
    ("authelia", "Authelia", false),
    ("vaultwarden", "Vaultwarden", false),
    ("grafana", "Grafana", false),
    ("prometheus", "Prometheus", false),
    ("uptime kuma", "Uptime Kuma", false),
    ("netdata", "Netdata", false),
    ("glances", "Glances", false),
    ("beszel", "Beszel", false),
    ("cockpit", "Cockpit", false),
    ("webmin", "Webmin", false),
    ("minio", "MinIO", false),
    ("syncthing", "Syncthing", false),
    ("nextcloud", "Nextcloud", false),
    ("paperless-ngx", "Paperless-ngx", false),
    ("gitea", "Gitea", false),
    ("forgejo", "Forgejo", false),
    ("gitlab", "GitLab", false),
    ("homarr", "Homarr", false),
    ("casaos", "CasaOS", false),
    ("searxng", "SearXNG", false),
    ("kibana", "Kibana", false),
    ("neo4j", "Neo4j", false),
    ("you know, for search", "Elasticsearch", false),
];

/// Vrai si `word` figure dans `text` sans être collé à d'autres lettres : « dify » n'est pas
/// dans « modify ».
pub fn contains_word(text: &str, word: &str) -> bool {
    text.match_indices(word).any(|(at, _)| {
        !text[..at].ends_with(char::is_alphanumeric) && !text[at + word.len()..].starts_with(char::is_alphanumeric)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_are_unique_and_named() {
        let ports = default_ports();
        assert_eq!(ports.iter().collect::<BTreeSet<_>>().len(), ports.len());
        assert_eq!(name(11434), "Ollama");
        assert_eq!(name(25), "SMTP");
        assert_eq!(name(54321), "");
        // Une requête HTTP sur ce port ferait imprimer une page.
        assert!(SERVICES.iter().any(|s| s.port == 9100 && s.web == No));
    }

    #[test]
    fn port_lists() {
        assert_eq!(parse_ports("8081, 9000-9002 8081").unwrap(), [8081, 9000, 9001, 9002]);
        assert!(parse_ports("").unwrap().is_empty());
        for bad in ["0", "70000", "9-1", "http"] {
            assert!(parse_ports(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn whole_words_only() {
        assert!(contains_word("dify - login", "dify"));
        assert!(!contains_word("modify settings", "dify"));
        assert!(!contains_word("complex", "plex"));
    }

    #[test]
    fn catalog_is_consistent() {
        let ports = default_ports();
        assert_eq!(
            ports.iter().collect::<BTreeSet<_>>().len(),
            ports.len(),
            "port en double"
        );
        for port in [3100, 9119, 8000, 11434, 18789] {
            assert!(ports.contains(&port), "{port}");
        }
    }

    #[test]
    fn finds_apps_in_titles() {
        assert_eq!(app_in_title("Homebox | Accueil"), Some("HomeBox"));
        // Un mot courant dans une phrase ne suffit pas.
        assert_eq!(app_in_title("Are you sure to trip"), None);
        assert_eq!(app_in_title(""), None);
    }
}
