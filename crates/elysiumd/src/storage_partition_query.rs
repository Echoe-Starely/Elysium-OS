//! Decode a block number supplied as a URL query value.
pub(super) fn parse(input: &str) -> Option<String> {
    if input.len() > 63 {
        return None;
    }
    let mut decoded = String::with_capacity(21);
    let mut bytes = input.bytes();
    while let Some(value) = bytes.next() {
        let value = if value == b'%' {
            let high = (bytes.next()? as char).to_digit(16)?;
            let low = (bytes.next()? as char).to_digit(16)?;
            u8::try_from(high * 16 + low).ok()?
        } else {
            value
        };
        if !(value.is_ascii_digit() || value == b':') || decoded.len() >= 21 {
            return None;
        }
        decoded.push(value as char);
    }
    let (major, minor) = decoded.split_once(':')?;
    let major = major.parse::<u32>().ok()?;
    let minor = minor.parse::<u32>().ok()?;
    (decoded == format!("{major}:{minor}")).then_some(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accepts_browser_encoding_and_rejects_ambiguous_device_ids() {
        for input in ["254:17", "254%3A17", "254%3a17", "%32%35%34%3A17"] {
            assert_eq!(parse(input).as_deref(), Some("254:17"), "{input}");
        }
        for input in [
            "/dev/vdb1",
            "0254:17",
            "254:017",
            "254%253A17",
            "254:17&extra=1",
            "254%3A17%26extra%3D1",
            "254:+17",
            "254:%",
            "4294967296:1",
            "254::17",
        ] {
            assert!(parse(input).is_none(), "{input}");
        }
    }
}
