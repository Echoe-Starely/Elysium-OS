//! Exact reviewed source-line relocation; never a general shell rewriter.
use super::{FileReport, invalid};
use std::{collections::BTreeSet, io};
pub(super) const RECIPE: &str = "reviewedMwan3IncludeRelocationV1";
const PATHS: [&str; 3] = [
    "/etc/init.d/mwan3",
    "/lib/mwan3/mwan3.sh",
    "/lib/mwan3/common.sh",
];
pub(super) fn body(
    package: &str,
    version: &str,
    path: &str,
    phase: &str,
    raw: &[u8],
) -> io::Result<(Vec<u8>, &'static str)> {
    if !["o", "t"].contains(&phase) {
        return Err(invalid());
    }
    if package != "mwan3" {
        return if path.starts_with("/etc/init.d/") {
            Ok((raw.to_vec(), "identity"))
        } else {
            Err(invalid())
        };
    }
    if version != "2.12.0-r3"
        || !PATHS.contains(&path)
        || raw != super::super::init_targets::reviewed_body(package, version, path)?
    {
        return Err(invalid());
    }
    let dependency = match path {
        "/etc/init.d/mwan3" => Some("mwan3.sh"),
        "/lib/mwan3/mwan3.sh" => Some("common.sh"),
        _ => None,
    };
    let Some(dependency) = dependency else {
        return Ok((raw.to_vec(), "identity"));
    };
    let text = std::str::from_utf8(raw).map_err(|_| invalid())?;
    let needle = format!(". \"${{IPKG_INSTROOT}}/lib/mwan3/{dependency}\"\n");
    let matches = text.match_indices(&needle).collect::<Vec<_>>();
    if matches.len() != 1 || (matches[0].0 != 0 && raw[matches[0].0 - 1] != b'\n') {
        return Err(invalid());
    }
    let replacement = format!(". \"/i/{phase}/l/{dependency}\"\n");
    Ok((text.replacen(&needle, &replacement, 1).into_bytes(), RECIPE))
}
pub(super) fn complete(files: &[FileReport]) -> io::Result<()> {
    for origin in ["installedBaseline", "authenticatedTarget"] {
        let selected = files
            .iter()
            .filter(|e| e.origin == origin && e.package == "mwan3")
            .collect::<Vec<_>>();
        if !selected.is_empty()
            && (selected.len() != PATHS.len()
                || selected.iter().any(|e| e.version != "2.12.0-r3")
                || selected
                    .iter()
                    .map(|e| e.path.as_str())
                    .collect::<BTreeSet<_>>()
                    != PATHS.into_iter().collect())
        {
            return Err(invalid());
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reviewed_mwan3_relocation_changes_only_two_exact_lines_in_each_phase() {
        for phase in ["o", "t"] {
            for path in PATHS {
                let raw =
                    super::super::super::init_targets::reviewed_body("mwan3", "2.12.0-r3", path)
                        .unwrap();
                let (derived, recipe) = body("mwan3", "2.12.0-r3", path, phase, &raw).unwrap();
                if path.ends_with("common.sh") {
                    assert_eq!(raw, derived);
                    assert_eq!(recipe, "identity");
                } else {
                    assert_eq!(recipe, RECIPE);
                    let derived = String::from_utf8(derived).unwrap();
                    let original = String::from_utf8(raw).unwrap();
                    let dependency = if path.ends_with("mwan3.sh") {
                        "common.sh"
                    } else {
                        "mwan3.sh"
                    };
                    assert_eq!(
                        derived.replace(
                            &format!("/i/{phase}/l/{dependency}"),
                            &format!("${{IPKG_INSTROOT}}/lib/mwan3/{dependency}")
                        ),
                        original
                    );
                    assert_eq!(derived.lines().count(), original.lines().count());
                }
            }
        }
    }
    #[test]
    fn reviewed_mwan3_relocation_refuses_changed_version_path_bytes_or_phase() {
        let raw = super::super::super::init_targets::reviewed_body("mwan3", "2.12.0-r3", PATHS[0])
            .unwrap();
        for (version, path, phase) in [
            ("2.12.1-r1", PATHS[0], "t"),
            ("2.12.0-r3", "/etc/init.d/other", "t"),
            ("2.12.0-r3", PATHS[0], "../t"),
        ] {
            assert!(body("mwan3", version, path, phase, &raw).is_err());
        }
        for mutation in [
            raw[..raw.len() - 1].to_vec(),
            [raw.as_slice(), b"\n# changed"].concat(),
            [
                raw.as_slice(),
                b". \"${IPKG_INSTROOT}/lib/mwan3/mwan3.sh\"\n",
            ]
            .concat(),
        ] {
            assert!(body("mwan3", "2.12.0-r3", PATHS[0], "t", &mutation).is_err());
        }
        assert_eq!(
            body("rpcd", "other", "/etc/init.d/rpcd", "o", &raw).unwrap(),
            (raw, "identity")
        );
    }
}
