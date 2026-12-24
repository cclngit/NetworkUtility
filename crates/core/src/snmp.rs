//! SNMP v2c. La communauté circule en clair : à réserver à un réseau de confiance.

use std::{
    net::Ipv4Addr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use snmp2::{AsyncSession, Oid, Pdu, Value};
use tokio::time::timeout;

const TIMEOUT: Duration = Duration::from_secs(3);
const MAX_ROWS: usize = 10_000;

#[derive(Clone, Debug)]
pub struct SnmpTarget {
    pub host: String,
    pub port: u16,
    pub community: String,
}

/// Une variable lue : OID et valeur mise en forme.
#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub oid: String,
    pub value: String,
}

pub const SYSTEM: &[(&str, &str)] = &[
    ("Description", "1.3.6.1.2.1.1.1.0"),
    ("Durée de fonctionnement", "1.3.6.1.2.1.1.3.0"),
    ("Contact", "1.3.6.1.2.1.1.4.0"),
    ("Nom", "1.3.6.1.2.1.1.5.0"),
    ("Emplacement", "1.3.6.1.2.1.1.6.0"),
];

fn parse_oid(text: &str) -> Result<Vec<u64>> {
    let parts: Option<Vec<u64>> = text
        .trim()
        .trim_start_matches('.')
        .split('.')
        .map(|p| p.parse().ok())
        .collect();
    match parts {
        Some(p) if p.len() >= 2 && p[0] <= 2 && (p[0] == 2 || p[1] < 40) => Ok(p),
        _ => bail!("OID invalide : « {text} » (exemple : 1.3.6.1.2.1.1.1.0)"),
    }
}

fn to_oid(parts: &[u64]) -> Result<Oid<'static>> {
    Oid::from(parts).map_err(|e| anyhow::anyhow!("OID invalide : {e:?}"))
}

fn show(value: &Value<'_>) -> String {
    match value {
        Value::OctetString(bytes) => match std::str::from_utf8(bytes) {
            Ok(s) if !s.contains(|c: char| c.is_control() && !matches!(c, '\r' | '\n' | '\t')) => s.to_owned(),
            _ => bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":"),
        },
        Value::Boolean(v) => v.to_string(),
        Value::Integer(v) => v.to_string(),
        Value::Counter32(v) | Value::Unsigned32(v) => v.to_string(),
        Value::Counter64(v) => v.to_string(),
        Value::Timeticks(v) => {
            let s = v / 100;
            format!("{} j {:02}:{:02}:{:02}", s / 86400, s / 3600 % 24, s / 60 % 60, s % 60)
        }
        Value::IpAddress(ip) => Ipv4Addr::from(*ip).to_string(),
        Value::ObjectIdentifier(oid) => oid.to_string(),
        Value::Null => "(vide)".into(),
        Value::NoSuchObject | Value::NoSuchInstance => "(absent)".into(),
        Value::EndOfMibView => "(fin)".into(),
        other => format!("{other:?}"),
    }
}

fn check(pdu: &Pdu<'_>) -> Result<()> {
    let reason = match pdu.error_status {
        0 => return Ok(()),
        1 => "réponse trop volumineuse",
        2 => "OID inconnu",
        3 | 7..=10 => "valeur ou type refusé",
        4 | 17 => "variable en lecture seule",
        6 | 16 => "accès refusé pour cette communauté",
        _ => "échec signalé par l'équipement",
    };
    bail!("SNMP : {reason} (code {})", pdu.error_status)
}

async fn open(target: &SnmpTarget) -> Result<AsyncSession> {
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1, |d| d.subsec_nanos() as i32 & 0x3fff_ffff);
    let address = (target.host.clone(), target.port);
    AsyncSession::new_v2c(address, target.community.as_bytes(), seed)
        .await
        .with_context(|| format!("connexion SNMP à {}", target.host))
}

/// Applique le délai et traduit les erreurs de la bibliothèque.
async fn wait<T>(request: impl Future<Output = std::result::Result<T, snmp2::Error>>) -> Result<T> {
    match timeout(TIMEOUT, request).await {
        Err(_) => bail!("aucune réponse SNMP (équipement muet, SNMP désactivé ou communauté incorrecte)"),
        Ok(Err(snmp2::Error::Receive)) => bail!("l'équipement refuse SNMP (port UDP fermé)"),
        Ok(result) => result.map_err(|e| anyhow::anyhow!("erreur SNMP : {e:?}")),
    }
}

pub async fn get(target: &SnmpTarget, oids: &[&str]) -> Result<Vec<Row>> {
    let oids: Vec<Oid> = oids.iter().map(|o| to_oid(&parse_oid(o)?)).collect::<Result<_>>()?;
    let mut session = open(target).await?;
    let pdu = wait(session.get_many(&oids.iter().collect::<Vec<_>>())).await?;
    check(&pdu)?;
    Ok(pdu
        .varbinds
        .map(|(oid, value)| Row {
            oid: oid.to_string(),
            value: show(&value),
        })
        .collect())
}

/// Identité de l'équipement, avec des libellés lisibles à la place des OID.
pub async fn system_info(target: &SnmpTarget) -> Result<Vec<Row>> {
    let oids: Vec<&str> = SYSTEM.iter().map(|(_, oid)| *oid).collect();
    let rows = get(target, &oids).await?;
    Ok(SYSTEM
        .iter()
        .zip(rows)
        .map(|((label, _), row)| Row {
            oid: (*label).into(),
            value: row.value,
        })
        .collect())
}

pub async fn walk(target: &SnmpTarget, root: &str) -> Result<Vec<Row>> {
    let root = parse_oid(root)?;
    let mut session = open(target).await?;
    let mut current = root.clone();
    let mut rows = Vec::new();
    loop {
        let oid = to_oid(&current)?;
        let pdu = wait(session.getbulk(&[&oid], 0, 20)).await?;
        check(&pdu)?;
        let before = rows.len();
        for (oid, value) in pdu.varbinds {
            let parts = parse_oid(&oid.to_string())?;
            // Un OID qui n'avance pas ferait boucler le parcours sans fin.
            if matches!(value, Value::EndOfMibView) || !parts.starts_with(&root) || parts <= current {
                return Ok(rows);
            }
            rows.push(Row {
                oid: oid.to_string(),
                value: show(&value),
            });
            if rows.len() >= MAX_ROWS {
                return Ok(rows);
            }
            current = parts;
        }
        if rows.len() == before {
            return Ok(rows);
        }
    }
}

/// Valeur à écrire, notée `type:valeur` : `i` entier, `u` non signé, `s` texte, `a` adresse IPv4.
#[derive(Clone, Debug, PartialEq)]
pub enum SetValue {
    Integer(i64),
    Unsigned(u32),
    Text(String),
    Address(Ipv4Addr),
}

impl std::str::FromStr for SetValue {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let (kind, value) = text
            .split_once(':')
            .context("valeur attendue sous la forme type:valeur (i, u, s ou a)")?;
        Ok(match kind {
            "i" => Self::Integer(value.parse::<i32>().context("entier invalide")?.into()),
            "u" => Self::Unsigned(value.parse().context("entier non signé invalide")?),
            "s" => Self::Text(value.into()),
            "a" => Self::Address(value.parse().context("adresse IPv4 invalide")?),
            _ => bail!("type SNMP inconnu : « {kind} » (i, u, s ou a)"),
        })
    }
}

pub async fn set(target: &SnmpTarget, oid: &str, value: &SetValue) -> Result<Vec<Row>> {
    let oid = to_oid(&parse_oid(oid)?)?;
    let value = match value {
        SetValue::Integer(v) => Value::Integer(*v),
        SetValue::Unsigned(v) => Value::Unsigned32(*v),
        SetValue::Text(v) => Value::OctetString(v.as_bytes()),
        SetValue::Address(v) => Value::IpAddress(v.octets()),
    };
    let mut session = open(target).await?;
    let pdu = wait(session.set(&[(&oid, value)])).await?;
    check(&pdu)?;
    Ok(pdu
        .varbinds
        .map(|(oid, value)| Row {
            oid: oid.to_string(),
            value: show(&value),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_oids_and_values() {
        assert_eq!(parse_oid(".1.3.6").unwrap(), [1, 3, 6]);
        assert!(parse_oid("1").is_err());
        assert!(parse_oid("1.99.1").is_err());
        assert!(parse_oid("sysName").is_err());
        assert_eq!("i:-2".parse::<SetValue>().unwrap(), SetValue::Integer(-2));
        assert_eq!("s:a:b".parse::<SetValue>().unwrap(), SetValue::Text("a:b".into()));
        assert!("x:1".parse::<SetValue>().is_err());
        assert!("1".parse::<SetValue>().is_err());
    }

    /// Faux agent : rejoue la requête comme réponse, avec une valeur texte pour l'OID demandé.
    #[tokio::test]
    async fn reads_a_value_from_an_agent() {
        let agent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = agent.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0; 1500];
            let (n, from) = agent.recv_from(&mut buf).await.unwrap();
            // Requête v2c à une variable : la valeur NULL (05 00) termine le paquet.
            let mut reply = buf[..n].to_vec();
            assert_eq!(reply[n - 2..], [5, 0]);
            reply.truncate(n - 2);
            reply.extend([4, 2, b'o', b'k']);
            let pdu = 7 + buf[6] as usize;
            assert_eq!(reply[pdu], 0xa0);
            reply[pdu] = 0xa2;
            // Longueurs englobantes : message, PDU, liste, variable.
            let oid_len = 10; // 06 08 + 8 octets
            let varbind = n - 2 - oid_len - 2;
            for at in [1, pdu + 1, varbind - 1, varbind + 1] {
                reply[at] += 2;
            }
            agent.send_to(&reply, from).await.unwrap();
        });
        let target = SnmpTarget {
            host: "127.0.0.1".into(),
            port,
            community: "public".into(),
        };
        let rows = get(&target, &["1.3.6.1.2.1.1.5.0"]).await.unwrap();
        assert_eq!(
            rows,
            [Row {
                oid: "1.3.6.1.2.1.1.5.0".into(),
                value: "ok".into()
            }]
        );
    }
}
