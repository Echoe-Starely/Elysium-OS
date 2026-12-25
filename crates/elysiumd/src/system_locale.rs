//! Only fixed, offline rules reach UCI. The r1274 image has no zoneinfo database.
//! Preserve the chosen IANA city where several cities have the same POSIX rule.
use serde::{Deserialize, Deserializer};

pub(crate) type Zone = (&'static str, &'static str);

const ZONES: &[Zone] = &[
    ("UTC", "UTC0"),
    ("Pacific/Honolulu", "HST10"),
    ("America/Anchorage", "AKST9AKDT,M3.2.0,M11.1.0"),
    ("America/Los_Angeles", "PST8PDT,M3.2.0,M11.1.0"),
    ("America/Phoenix", "MST7"),
    ("America/Denver", "MST7MDT,M3.2.0,M11.1.0"),
    ("America/Chicago", "CST6CDT,M3.2.0,M11.1.0"),
    ("America/Mexico_City", "CST6"),
    ("America/New_York", "EST5EDT,M3.2.0,M11.1.0"),
    ("America/Toronto", "EST5EDT,M3.2.0,M11.1.0"),
    ("America/Bogota", "<-05>5"),
    ("America/Sao_Paulo", "<-03>3"),
    ("Europe/London", "GMT0BST,M3.5.0/1,M10.5.0"),
    ("Europe/Paris", "CET-1CEST,M3.5.0,M10.5.0/3"),
    ("Europe/Berlin", "CET-1CEST,M3.5.0,M10.5.0/3"),
    ("Europe/Rome", "CET-1CEST,M3.5.0,M10.5.0/3"),
    ("Europe/Madrid", "CET-1CEST,M3.5.0,M10.5.0/3"),
    ("Europe/Helsinki", "EET-2EEST,M3.5.0/3,M10.5.0/4"),
    ("Africa/Johannesburg", "SAST-2"),
    ("Europe/Moscow", "MSK-3"),
    ("Europe/Istanbul", "<+03>-3"),
    ("Asia/Dubai", "<+04>-4"),
    ("Asia/Karachi", "PKT-5"),
    ("Asia/Kolkata", "IST-5:30"),
    ("Asia/Kathmandu", "<+0545>-5:45"),
    ("Asia/Dhaka", "<+06>-6"),
    ("Asia/Bangkok", "<+07>-7"),
    ("Asia/Jakarta", "WIB-7"),
    ("Asia/Shanghai", "CST-8"),
    ("Asia/Hong_Kong", "HKT-8"),
    ("Asia/Taipei", "CST-8"),
    ("Asia/Singapore", "<+08>-8"),
    ("Asia/Kuala_Lumpur", "<+08>-8"),
    ("Asia/Manila", "PST-8"),
    ("Australia/Perth", "AWST-8"),
    ("Asia/Tokyo", "JST-9"),
    ("Asia/Seoul", "KST-9"),
    ("Australia/Adelaide", "ACST-9:30ACDT,M10.1.0,M4.1.0/3"),
    ("Australia/Brisbane", "AEST-10"),
    ("Australia/Sydney", "AEST-10AEDT,M10.1.0,M4.1.0/3"),
    ("Australia/Melbourne", "AEST-10AEDT,M10.1.0,M4.1.0/3"),
    ("Pacific/Auckland", "NZST-12NZDT,M9.5.0,M4.1.0/3"),
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Patch {
    #[serde(default, deserialize_with = "present")]
    language: Option<String>,
    #[serde(default, deserialize_with = "present")]
    time_zone: Option<String>,
}

// Omission means "leave unchanged". Explicit null and empty patches are invalid.
fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Change {
    pub language: Option<&'static str>,
    pub zone: Option<Zone>,
}

impl Change {
    pub(crate) fn parse(body: &[u8]) -> Option<Self> {
        if body.len() > 512 || !body.trim_ascii_start().starts_with(b"{") {
            return None;
        }
        let patch: Patch = serde_json::from_slice(body).ok()?;
        let language = match patch.language.as_deref() {
            None => None,
            Some("zh-CN") => Some("zh-CN"),
            Some("en-US") => Some("en-US"),
            _ => return None,
        };
        let zone = match patch.time_zone {
            None => None,
            Some(name) => Some(*ZONES.iter().find(|(id, _)| name == *id)?),
        };
        (language.is_some() || zone.is_some()).then_some(Self { language, zone })
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn zone_name<'a>(
    active: Option<&'a str>,
    configured: Option<&'a str>,
) -> Option<&'a str> {
    let active = active?;
    if matches!(
        active,
        "UTC" | "GMT" | "GMT0" | "UTC0" | "Etc/UTC" | "Etc/GMT"
    ) {
        return Some("UTC");
    }
    if let Some(&(name, _)) = ZONES
        .iter()
        .find(|(name, rule)| Some(*name) == configured && *rule == active)
    {
        return Some(name);
    }
    if let Some(&(name, _)) = ZONES
        .iter()
        .find(|(name, rule)| *name == active || *rule == active)
    {
        return Some(name);
    }
    // Preserve other existing IANA links on installations with their own zoneinfo.
    (active.len() <= 96
        && active.contains('/')
        && active.split('/').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_+-".contains(&b))
        }))
    .then_some(active)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_and_console_advertise_the_same_zones() {
        let source = include_str!("../../../packages/contracts/src/systemLocale.ts");
        let list = source
            .split_once("SYSTEM_TIME_ZONES = [")
            .unwrap()
            .1
            .split_once("] as const")
            .unwrap()
            .0;
        let zones: Vec<_> = list
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.trim_matches([',', '"']))
            .collect();
        assert_eq!(zones, ZONES.iter().map(|z| z.0).collect::<Vec<_>>());
        for &(name, rule) in ZONES {
            let patch = format!(r#"{{"timeZone":"{name}"}}"#);
            assert_eq!(
                Change::parse(patch.as_bytes()).unwrap().zone,
                Some((name, rule))
            );
            assert_eq!(zone_name(Some(rule), Some(name)), Some(name));
        }
    }

    #[test]
    fn recognizes_live_rules_without_reinterpreting_custom_posix_values() {
        assert_eq!(zone_name(Some("CST-8"), None), Some("Asia/Shanghai"));
        assert_eq!(
            zone_name(Some("CST-8"), Some("Asia/Taipei")),
            Some("Asia/Taipei")
        );
        assert_eq!(zone_name(Some("GMT0"), Some("Asia/Tokyo")), Some("UTC"));
        assert_eq!(
            zone_name(Some("Asia/Ulaanbaatar"), None),
            Some("Asia/Ulaanbaatar")
        );
        assert_eq!(zone_name(Some("ZZZ-4"), None), None);
        assert_eq!(zone_name(None, Some("UTC")), None);
    }
}
