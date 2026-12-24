//! Ce que révèlent un nom d'hôte, un fabricant ou un identifiant de modèle.
//!
//! Ces indices valent sur tout réseau : ils viennent de l'équipement, pas de la box.

use crate::device::DeviceKind::{self, Computer, Iot, Media, Mobile, Network, Printer};

type Rule = (&'static str, &'static str, DeviceKind);

/// Suite distinctive cherchée n'importe où dans le nom (minuscules, tirets pour les espaces).
/// Du plus précis au plus général : le premier trouvé l'emporte.
#[rustfmt::skip]
const NAME_PARTS: &[Rule] = &[
    ("iphone", "iPhone", Mobile),
    ("ipad", "iPad", Mobile),
    ("ipod", "iPod touch", Mobile),
    ("apple-watch", "Apple Watch", Mobile),
    ("applewatch", "Apple Watch", Mobile),
    ("macbook-pro", "MacBook Pro", Computer),
    ("macbookpro", "MacBook Pro", Computer),
    ("macbook-air", "MacBook Air", Computer),
    ("macbookair", "MacBook Air", Computer),
    ("macbook", "MacBook", Computer),
    ("mac-mini", "Mac mini", Computer),
    ("macmini", "Mac mini", Computer),
    ("mac-studio", "Mac Studio", Computer),
    ("mac-pro", "Mac Pro", Computer),
    ("apple-tv", "Apple TV", Media),
    ("appletv", "Apple TV", Media),
    ("homepod", "HomePod", Media),
    ("galaxy-tab", "Tablette Samsung Galaxy Tab", Mobile),
    ("galaxy-book", "PC Samsung Galaxy Book", Computer),
    ("galaxy-watch", "Montre Samsung Galaxy", Mobile),
    ("galaxy", "Smartphone Samsung Galaxy", Mobile),
    ("pixel-tablet", "Tablette Google Pixel", Mobile),
    ("pixel-watch", "Montre Google Pixel", Mobile),
    ("redmi-pad", "Tablette Xiaomi Redmi Pad", Mobile),
    ("xiaomi-pad", "Tablette Xiaomi Pad", Mobile),
    ("mi-pad", "Tablette Xiaomi Pad", Mobile),
    ("matepad", "Tablette Huawei MatePad", Mobile),
    ("lenovo-tab", "Tablette Lenovo", Mobile),
    ("redmi", "Smartphone Xiaomi Redmi", Mobile),
    ("oneplus", "Smartphone OnePlus", Mobile),
    ("fairphone", "Smartphone Fairphone", Mobile),
    ("xperia", "Smartphone Sony Xperia", Mobile),
    ("realme", "Smartphone Realme", Mobile),
    ("motorola", "Smartphone Motorola", Mobile),
    ("nothing-phone", "Smartphone Nothing", Mobile),
    ("huawei", "Appareil Huawei", Mobile),
    ("kindle", "Liseuse Kindle", Mobile),
    ("android-tv", "Android TV", Media),
    ("androidtv", "Android TV", Media),
    ("android", "Android (smartphone ou tablette)", Mobile),
    ("thinkpad", "PC portable Lenovo ThinkPad", Computer),
    ("ideapad", "PC portable Lenovo IdeaPad", Computer),
    ("thinkcentre", "PC Lenovo ThinkCentre", Computer),
    ("latitude", "PC portable Dell Latitude", Computer),
    ("inspiron", "PC Dell Inspiron", Computer),
    ("optiplex", "PC Dell OptiPlex", Computer),
    ("elitebook", "PC portable HP EliteBook", Computer),
    ("probook", "PC portable HP ProBook", Computer),
    ("zenbook", "PC portable ASUS ZenBook", Computer),
    ("vivobook", "PC portable ASUS VivoBook", Computer),
    ("chromebook", "Chromebook", Computer),
    ("steamdeck", "Steam Deck", Media),
    ("steam-deck", "Steam Deck", Media),
    ("playstation", "PlayStation", Media),
    ("xbox", "Xbox", Media),
    ("nintendo", "Console Nintendo", Media),
    ("lgwebostv", "Téléviseur LG", Media),
    ("bravia", "Téléviseur Sony Bravia", Media),
    ("smart-tv", "Téléviseur", Media),
    ("smarttv", "Téléviseur", Media),
    ("fire-tv", "Amazon Fire TV", Media),
    ("firetv", "Amazon Fire TV", Media),
    ("repeteur-wifi-freebox", "Répéteur Wi-Fi Freebox", Network),
    ("truenas", "TrueNAS", Computer),
    ("diskstation", "NAS Synology", Computer),
    ("synology", "NAS Synology", Computer),
    ("openmediavault", "NAS OpenMediaVault", Computer),
    ("homeassistant", "Home Assistant", Iot),
    ("openwrt", "Routeur OpenWrt", Network),
    ("octopi", "OctoPrint (imprimante 3D)", Printer),
    ("shelly", "Shelly", Iot),
    ("tasmota", "Tasmota", Iot),
];

/// Mots courts ou courants : ils doivent former un mot entier du nom.
const NAME_WORDS: &[Rule] = &[
    ("imac", "iMac", Computer),
    ("pixel", "Smartphone Google Pixel", Mobile),
    ("poco", "Smartphone Xiaomi Poco", Mobile),
    ("honor", "Smartphone Honor", Mobile),
    ("oppo", "Smartphone Oppo", Mobile),
    ("vivo", "Smartphone Vivo", Mobile),
    ("moto", "Smartphone Motorola", Mobile),
    ("xiaomi", "Appareil Xiaomi", Mobile),
    ("tablet", "Tablette", Mobile),
    ("tablette", "Tablette", Mobile),
    ("smartphone", "Smartphone", Mobile),
    ("surface", "PC Microsoft Surface", Computer),
    ("laptop", "Ordinateur portable", Computer),
    ("notebook", "Ordinateur portable", Computer),
    ("pc", "PC", Computer),
    ("ps4", "PlayStation 4", Media),
    ("ps5", "PlayStation 5", Media),
    ("tv", "Téléviseur", Media),
];

/// Gammes suivies d'un numéro de modèle dans le nom donné d'usine : `pixel-11-pro`.
const RANGES: &[(&str, &str)] = &[
    ("pixel", "Google Pixel"),
    ("galaxy", "Samsung Galaxy"),
    ("redmi", "Xiaomi Redmi"),
    ("poco", "Xiaomi Poco"),
    ("oneplus", "OnePlus"),
    ("xperia", "Sony Xperia"),
    ("iphone", "iPhone"),
];

/// Modèle précis lu dans le nom (« Pixel-11-de-Léa » : Google Pixel 11).
fn exact_model(plain: &str) -> Option<(String, DeviceKind)> {
    const VARIANTS: [&str; 13] = [
        "pro", "max", "plus", "ultra", "mini", "lite", "xl", "fold", "flip", "fe", "tab", "note", "pad",
    ];
    let words: Vec<&str> = plain.split('-').filter(|w| !w.is_empty()).collect();
    let start = |range: &str| words.iter().position(|w| *w == range);
    // Références Samsung : SM-X… et SM-T… pour les tablettes.
    if let Some(at) = start("sm")
        && let Some(code) = words
            .get(at + 1)
            .filter(|c| c.len() >= 4 && c.contains(char::is_numeric))
    {
        let what = if code.starts_with(['x', 't', 'p']) {
            "Tablette"
        } else {
            "Smartphone"
        };
        return Some((format!("{what} Samsung SM-{}", code.to_uppercase()), Mobile));
    }
    let (at, brand) = RANGES.iter().find_map(|(range, brand)| Some((start(range)?, brand)))?;
    let model: Vec<String> = words[at + 1..]
        .iter()
        .take_while(|w| VARIANTS.contains(w) || (w.len() <= 4 && w.contains(char::is_numeric)))
        .map(|w| {
            // « xl » et « s24 » s'écrivent en capitales, « 9a » non.
            if ["xl", "fe"].contains(w) || w.starts_with(char::is_alphabetic) && w.contains(char::is_numeric) {
                return w.to_uppercase();
            }
            let mut letters = w.chars();
            letters
                .next()
                .map(|c| c.to_uppercase().chain(letters).collect())
                .unwrap_or_default()
        })
        .collect();
    let numbered = model.iter().any(|w| w.contains(char::is_numeric));
    numbered.then(|| (format!("{brand} {}", model.join(" ")), Mobile))
}

/// Nom tiré au sort : Android en change à chaque connexion, et d'autres appareils n'annoncent
/// qu'un identifiant.
pub fn is_random_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    let android = lower.strip_prefix("android_").is_some_and(|id| id.len() == 8);
    android || lower == "android" || name.chars().filter(char::is_ascii_hexdigit).count() >= 32
}

/// Type d'appareil déduit de son nom.
pub fn from_name(name: &str) -> Option<(String, DeviceKind)> {
    // « iPhone de Léa », « iPhone-de-Lea.lan » et « Leas_iPhone » se lisent de la même façon.
    let host = if name.contains(' ') {
        name
    } else {
        name.split('.').next()?
    };
    let plain: String = host
        .to_lowercase()
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { '-' })
        .collect();
    // Noms attribués par défaut par l'installation de Windows.
    for (prefix, len, label) in [
        ("desktop-", 7, "PC Windows"),
        ("laptop-", 8, "PC portable Windows"),
        ("win-", 11, "PC Windows"),
    ] {
        let default = plain.strip_prefix(prefix);
        if default.is_some_and(|id| id.len() == len && id.chars().all(char::is_alphanumeric)) {
            return Some((label.to_owned(), Computer));
        }
    }
    if let Some(exact) = exact_model(&plain) {
        return Some(exact);
    }
    let part = NAME_PARTS.iter().find(|(p, ..)| plain.contains(p));
    let word = || NAME_WORDS.iter().find(|(w, ..)| plain.split('-').any(|t| t == *w));
    part.or_else(word).map(|(_, label, kind)| ((*label).to_owned(), *kind))
}

/// Marques dont la carte réseau indique le genre d'appareil. Seulement probable : un même
/// fabricant fait parfois des produits très différents.
#[rustfmt::skip]
const BRANDS: &[Rule] = &[
    ("apple", "Appareil Apple", Computer),
    ("samsung electronics", "Appareil Samsung", Mobile),
    ("xiaomi", "Appareil Xiaomi", Mobile),
    ("huawei device", "Appareil Huawei", Mobile),
    ("honor device", "Smartphone Honor", Mobile),
    ("oneplus", "Smartphone OnePlus", Mobile),
    ("guangdong oppo", "Smartphone Oppo", Mobile),
    ("vivo mobile", "Smartphone Vivo", Mobile),
    ("realme", "Smartphone Realme", Mobile),
    ("motorola mobility", "Smartphone Motorola", Mobile),
    ("fairphone", "Smartphone Fairphone", Mobile),
    ("hmd global", "Smartphone Nokia", Mobile),
    ("nothing technology", "Smartphone Nothing", Mobile),
    ("tct mobile", "Smartphone Alcatel ou TCL", Mobile),
    ("zte corporation", "Appareil ZTE", Mobile),
    ("dell", "PC Dell", Computer),
    ("lenovo", "PC Lenovo", Computer),
    ("lcfc", "PC Lenovo", Computer),
    ("hp inc", "PC ou imprimante HP", Computer),
    ("hewlett packard", "PC ou serveur HP", Computer),
    ("acer", "PC Acer", Computer),
    ("micro-star", "PC MSI", Computer),
    ("giga-byte", "PC Gigabyte", Computer),
    ("asrock", "PC ASRock", Computer),
    ("asustek", "PC ou routeur ASUS", Computer),
    ("elitegroup", "PC", Computer),
    ("framework computer", "PC portable Framework", Computer),
    ("microsoft", "PC ou console Microsoft", Computer),
    ("super micro", "Serveur Supermicro", Computer),
    ("intel corporate", "PC (carte réseau Intel)", Computer),
    ("azurewave", "PC portable", Computer),
    ("liteon", "PC portable", Computer),
    ("rivet networks", "PC portable", Computer),
    ("compal", "PC portable", Computer),
    ("quanta", "PC portable", Computer),
    ("wistron", "PC portable", Computer),
    ("pegatron", "PC", Computer),
    ("clevo", "PC portable", Computer),
    ("lg electronics", "Appareil LG", Media),
    ("sony", "Appareil Sony", Media),
    ("tcl king", "Téléviseur TCL", Media),
    ("hisense", "Téléviseur Hisense", Media),
    ("tp vision", "Téléviseur Philips", Media),
    ("vizio", "Téléviseur Vizio", Media),
    ("roku", "Roku", Media),
    ("bose", "Enceinte Bose", Media),
    ("denon", "Ampli ou enceinte Denon", Media),
    ("yamaha", "Ampli ou enceinte Yamaha", Media),
    ("amazon tech", "Appareil Amazon (Echo, Fire TV ou Kindle)", Media),
    ("google", "Appareil Google (Nest ou Chromecast)", Media),
    ("nest labs", "Appareil Google Nest", Iot),
    ("valve", "Steam Deck", Media),
    ("yealink", "Téléphone IP Yealink", Iot),
    ("polycom", "Téléphone IP Polycom", Iot),
    ("grandstream", "Téléphone IP Grandstream", Iot),
    ("snom", "Téléphone IP Snom", Iot),
    ("hikvision", "Caméra Hikvision", Iot),
    ("dahua", "Caméra Dahua", Iot),
    ("axis communications", "Caméra Axis", Iot),
    ("reolink", "Caméra Reolink", Iot),
    ("tuya", "Objet connecté Tuya", Iot),
    ("allterco", "Shelly", Iot),
    ("shelly", "Shelly", Iot),
    ("ugreen", "NAS ou accessoire UGREEN", Computer),
    ("western digital", "NAS Western Digital", Computer),
    ("asustor", "NAS Asustor", Computer),
    ("terramaster", "NAS TerraMaster", Computer),
    ("raspberry", "Raspberry Pi", Computer),
];

pub fn from_vendor(vendor: &str) -> Option<(&'static str, DeviceKind)> {
    let vendor = vendor.to_lowercase();
    let rule = BRANDS.iter().find(|(brand, ..)| vendor.contains(brand))?;
    Some((rule.1, rule.2))
}

/// Identifiants des modèles Apple récents.
#[rustfmt::skip]
const APPLE: &[(&str, &str)] = &[
    ("MacBookAir10,1", "MacBook Air (M1)"),
    ("Mac14,2", "MacBook Air 13 pouces (M2)"),
    ("Mac14,15", "MacBook Air 15 pouces (M2)"),
    ("Mac15,12", "MacBook Air 13 pouces (M3)"),
    ("Mac15,13", "MacBook Air 15 pouces (M3)"),
    ("Mac16,12", "MacBook Air 13 pouces (M4)"),
    ("Mac16,13", "MacBook Air 15 pouces (M4)"),
    ("MacBookPro17,1", "MacBook Pro 13 pouces (M1)"),
    ("Mac14,7", "MacBook Pro 13 pouces (M2)"),
    ("Mac15,3", "MacBook Pro 14 pouces (M3)"),
    ("Mac16,1", "MacBook Pro 14 pouces (M4)"),
    ("Macmini9,1", "Mac mini (M1)"),
    ("Mac14,3", "Mac mini (M2)"),
    ("Mac14,12", "Mac mini (M2 Pro)"),
    ("Mac16,10", "Mac mini (M4)"),
    ("Mac16,11", "Mac mini (M4 Pro)"),
    ("iMac21,1", "iMac (M1)"),
    ("iMac21,2", "iMac (M1)"),
    ("Mac15,4", "iMac (M3)"),
    ("Mac15,5", "iMac (M3)"),
    ("Mac16,2", "iMac (M4)"),
    ("Mac16,3", "iMac (M4)"),
    ("Mac13,1", "Mac Studio (M1)"),
    ("Mac13,2", "Mac Studio (M1)"),
    ("Mac14,13", "Mac Studio (M2)"),
    ("Mac14,14", "Mac Studio (M2)"),
    ("iPhone12,1", "iPhone 11"),
    ("iPhone12,3", "iPhone 11 Pro"),
    ("iPhone12,5", "iPhone 11 Pro Max"),
    ("iPhone12,8", "iPhone SE (2e génération)"),
    ("iPhone13,1", "iPhone 12 mini"),
    ("iPhone13,2", "iPhone 12"),
    ("iPhone13,3", "iPhone 12 Pro"),
    ("iPhone13,4", "iPhone 12 Pro Max"),
    ("iPhone14,2", "iPhone 13 Pro"),
    ("iPhone14,3", "iPhone 13 Pro Max"),
    ("iPhone14,4", "iPhone 13 mini"),
    ("iPhone14,5", "iPhone 13"),
    ("iPhone14,6", "iPhone SE (3e génération)"),
    ("iPhone14,7", "iPhone 14"),
    ("iPhone14,8", "iPhone 14 Plus"),
    ("iPhone15,2", "iPhone 14 Pro"),
    ("iPhone15,3", "iPhone 14 Pro Max"),
    ("iPhone15,4", "iPhone 15"),
    ("iPhone15,5", "iPhone 15 Plus"),
    ("iPhone16,1", "iPhone 15 Pro"),
    ("iPhone16,2", "iPhone 15 Pro Max"),
    ("iPhone17,1", "iPhone 16 Pro"),
    ("iPhone17,2", "iPhone 16 Pro Max"),
    ("iPhone17,3", "iPhone 16"),
    ("iPhone17,4", "iPhone 16 Plus"),
    ("AppleTV5,3", "Apple TV HD"),
    ("AppleTV6,2", "Apple TV 4K"),
    ("AppleTV11,1", "Apple TV 4K (2e génération)"),
    ("AppleTV14,1", "Apple TV 4K (3e génération)"),
    ("AudioAccessory5,1", "HomePod mini"),
    ("AudioAccessory6,1", "HomePod (2e génération)"),
];

/// Modèle Apple d'après son identifiant (`iPhone15,2`). `None` si ce n'en est pas un.
pub fn apple_model(id: &str) -> Option<(String, DeviceKind)> {
    const FAMILIES: &[Rule] = &[
        ("iPhone", "iPhone", Mobile),
        ("iPad", "iPad", Mobile),
        ("iPod", "iPod touch", Mobile),
        ("Watch", "Apple Watch", Mobile),
        ("AppleTV", "Apple TV", Media),
        ("AudioAccessory", "HomePod", Media),
        ("RealityDevice", "Apple Vision Pro", Mobile),
        ("MacBookAir", "MacBook Air", Computer),
        ("MacBookPro", "MacBook Pro", Computer),
        ("MacBook", "MacBook", Computer),
        ("Macmini", "Mac mini", Computer),
        ("MacPro", "Mac Pro", Computer),
        ("iMacPro", "iMac Pro", Computer),
        ("iMac", "iMac", Computer),
        ("Mac", "Mac", Computer),
    ];
    let (family, kind, rest) = FAMILIES
        .iter()
        .find_map(|(prefix, name, kind)| Some((*name, *kind, id.strip_prefix(prefix)?)))?;
    let (major, minor) = rest.split_once(',')?;
    if major.parse::<u8>().is_err() || minor.parse::<u8>().is_err() {
        return None;
    }
    let known = APPLE.iter().find(|(known, _)| *known == id);
    let name = known.map_or_else(|| format!("{family} ({id})"), |(_, name)| (*name).to_owned());
    Some((name, kind))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> String {
        from_name(text).map_or(String::new(), |(label, _)| label)
    }

    #[test]
    fn reads_device_names() {
        assert_eq!(name("iPhone-de-Lea.local"), "iPhone");
        assert_eq!(name("Léa’s iPad"), "iPad");
        assert_eq!(name("Android_AB12CD34"), "Android (smartphone ou tablette)");
        assert_eq!(name("Galaxy-Tab-de-Lea"), "Tablette Samsung Galaxy Tab");
        assert_eq!(name("Galaxy-Tab-S9-Ultra"), "Samsung Galaxy Tab S9 Ultra");
        assert_eq!(name("Galaxy-S24.lan"), "Samsung Galaxy S24");
        assert_eq!(name("SM-X710"), "Tablette Samsung SM-X710");
        assert_eq!(name("pixel-11-pro.home"), "Google Pixel 11 Pro");
        assert_eq!(name("Pixel-11-de-Lea"), "Google Pixel 11");
        assert_eq!(name("Pixel 9a"), "Google Pixel 9a");
        assert_eq!(name("Pixel-de-Lea"), "Smartphone Google Pixel");
        assert_eq!(name("DESKTOP-4F7K2QX"), "PC Windows");
        assert_eq!(name("LAPTOP-9ABCDEF1"), "PC portable Windows");
        assert_eq!(name("pc-salon.home"), "PC");
        assert_eq!(name("MacBook-Air-de-Paul"), "MacBook Air");
    }

    #[test]
    fn spots_random_names() {
        assert!(is_random_name("Android_AB12CD34"));
        assert!(is_random_name("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"));
        assert!(!is_random_name("pixel-11-pro") && !is_random_name("android9"));
    }

    #[test]
    fn ignores_lookalikes() {
        for text in [
            "",
            "animacion",
            "pcb-lab",
            "desktop-truc",
            "tvheadend",
            "web01",
            "spixelate",
        ] {
            assert_eq!(name(text), "", "{text}");
        }
    }

    #[test]
    fn reads_apple_models() {
        let model = |id| apple_model(id).map(|(name, _)| name);
        assert_eq!(model("Mac16,13").unwrap(), "MacBook Air 15 pouces (M4)");
        assert_eq!(model("iPhone15,2").unwrap(), "iPhone 14 Pro");
        assert_eq!(model("iPad99,1").unwrap(), "iPad (iPad99,1)");
        // Samba et TrueNAS se présentent comme un Mac pour l'icône du Finder.
        assert_eq!(model("MacPro7,1@ECOLOR=226,226,224"), None);
        assert_eq!(model("Xserve"), None);
    }

    #[test]
    fn reads_vendors() {
        assert_eq!(from_vendor("Dell Inc.").unwrap().0, "PC Dell");
        assert_eq!(from_vendor("Inconnu SA"), None);
    }
}
