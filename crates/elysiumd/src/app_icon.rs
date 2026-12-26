//! Optional first line in an ELYKIT1 signed UI. No DOM, JS or service access is
//! needed to list an application, and older hosts can still load the UI.
use base64::{Engine, engine::general_purpose::STANDARD};

const MAX_PNG: usize = 64 * 1024;
const MAX_BASE64: usize = MAX_PNG.div_ceil(3) * 4;

pub(super) fn pair(ui: &[u8], native: bool) -> Option<[&str; 2]> {
    let (start, end) = if native {
        ("const ElysiumIcons=", ";")
    } else {
        ("<!--ElysiumIcons=", "-->")
    };
    if !ui.starts_with(start.as_bytes()) {
        return None;
    }
    let head = &ui[..ui.len().min(2 * MAX_BASE64 + 64)];
    let line = std::str::from_utf8(&head[..head.iter().position(|&b| b == b'\n')?]).ok()?;
    let raw = line
        .trim_end_matches('\r')
        .strip_prefix(start)?
        .strip_suffix(end)?;
    let icons: [&str; 2] = serde_json::from_str(raw).ok()?;
    icons
        .iter()
        .all(|s| (44..=MAX_BASE64).contains(&s.len()))
        .then_some(icons)
}

pub(super) fn read(ui: &[u8], native: bool, hash: &str, query: &str) -> Option<Vec<u8>> {
    let theme = match query.split_once("&v=") {
        Some((theme, version)) if version == hash => theme,
        Some(_) => return None,
        None => query,
    };
    let index = match theme {
        "theme=light" => 0,
        "theme=dark" => 1,
        _ => return None,
    };
    let data = STANDARD.decode(pair(ui, native)?[index]).ok()?;
    if data.len() > MAX_PNG || !data.starts_with(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR") {
        return None;
    }
    for bytes in data.get(16..24)?.chunks_exact(4) {
        if !(1..=512).contains(&u32::from_be_bytes(bytes.try_into().ok()?)) {
            return None;
        }
    }
    data.ends_with(b"\0\0\0\0IEND\xaeB`\x82").then_some(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    const PNG: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";

    #[test]
    fn native_and_html_use_only_the_signed_header() {
        for (native, start, end) in [
            (true, "const ElysiumIcons=", ";"),
            (false, "<!--ElysiumIcons=", "-->"),
        ] {
            let bad = STANDARD.encode([0u8; 64]);
            let ui = format!("{start}[\"{PNG}\",\"{bad}\"]{end}\r\napp");
            let get = |query| read(ui.as_bytes(), native, "current", query);
            assert_eq!(
                get("theme=light&v=current").unwrap(),
                STANDARD.decode(PNG).unwrap()
            );
            assert!(get("theme=light&v=old").is_none());
            assert!(get("theme=light").is_some());
            assert!(get("theme=dark").is_none());
            assert!(get("theme=unknown").is_none());
            assert!(pair(ui.as_bytes(), !native).is_none());
        }
    }
    #[test]
    fn missing_or_oversized_icons_do_not_load() {
        for old in [
            "const ElysiumHost=window.host;",
            "<html>",
            "const ElysiumIcons=bad;\n",
        ] {
            assert!(pair(old.as_bytes(), true).is_none());
            assert!(pair(old.as_bytes(), false).is_none());
        }
        let mut png = STANDARD.decode(PNG).unwrap();
        png[16..20].copy_from_slice(&513u32.to_be_bytes());
        for bytes in [png, vec![0u8; MAX_PNG + 1]] {
            let dark = STANDARD.encode(bytes);
            let line = format!("const ElysiumIcons=[\"{PNG}\",\"{dark}\"];\n");
            assert!(read(line.as_bytes(), true, "a", "theme=dark").is_none());
        }
    }
}
