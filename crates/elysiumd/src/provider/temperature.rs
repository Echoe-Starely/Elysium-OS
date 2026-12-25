use crate::contract::CpuTemperatureSource;
use std::fs;
use std::path::{Path, PathBuf};

pub(super) struct Reading {
    pub(super) path: PathBuf,
    pub(super) label: String,
    pub(super) celsius: f64,
    source: Option<CpuTemperatureSource>,
}

fn cpu_sensor_name(name: &str) -> bool {
    // Diagnostics also expose CPU-related channels whose physical source is unknown.
    [
        "coretemp", "k10temp", "zenpower", "cpu", "pkg", "soc_dts", "x86",
    ]
    .iter()
    .any(|key| name.contains(key))
}

fn numbered(label: &str, prefix: &str) -> bool {
    label
        .strip_prefix(prefix)
        .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
}

fn source(driver: &str, label: &str) -> Option<CpuTemperatureSource> {
    use CpuTemperatureSource::*;
    let label = label.to_ascii_lowercase();
    match driver {
        "x86_pkg_temp" => Some(Package),
        "coretemp" if numbered(&label, "package id ") || numbered(&label, "physical id ") => {
            Some(Package)
        }
        "coretemp" if numbered(&label, "core ") => Some(HottestCore),
        "k10temp" | "zenpower" if label == "tdie" => Some(Die),
        "soc_dts" => Some(Soc),
        name if numbered(name, "soc_dts") => Some(Soc),
        _ => None,
    }
}

fn reading(path: PathBuf, driver: &str, label: String) -> Option<Reading> {
    let milli = fs::read_to_string(&path).ok()?.trim().parse::<i32>().ok()?;
    if milli <= -20_000 || milli >= 150_000 {
        return None;
    }
    Some(Reading {
        path,
        source: source(driver, &label),
        label,
        celsius: (f64::from(milli) / 100.0).round() / 10.0,
    })
}

fn entries(dir: PathBuf) -> impl Iterator<Item = fs::DirEntry> {
    fs::read_dir(dir).into_iter().flatten().flatten()
}

fn readings_at(thermal: &Path, hwmon: &Path) -> impl Iterator<Item = Reading> {
    let zones = entries(thermal.into()).filter_map(|zone| {
        if !numbered(&zone.file_name().to_string_lossy(), "thermal_zone") {
            return None;
        }
        let path = zone.path();
        let label = fs::read_to_string(path.join("type"))
            .ok()?
            .trim()
            .to_owned();
        let driver = label.to_ascii_lowercase();
        if !cpu_sensor_name(&driver) {
            return None;
        }
        reading(path.join("temp"), &driver, label)
    });
    let channels = entries(hwmon.into())
        .filter_map(|chip| {
            let path = chip.path();
            let name = fs::read_to_string(path.join("name"))
                .ok()?
                .trim()
                .to_ascii_lowercase();
            cpu_sensor_name(&name).then_some((path, name))
        })
        .flat_map(|(path, driver)| {
            entries(path).filter_map(move |channel| {
                let name = channel.file_name();
                let stem = name.to_str()?.strip_suffix("_input")?;
                if !numbered(stem, "temp") {
                    return None;
                }
                let path = channel.path();
                let label = fs::read_to_string(path.with_file_name(format!("{stem}_label")))
                    .map(|label| label.trim().to_owned())
                    .unwrap_or_else(|_| driver.clone());
                reading(path, &driver, label)
            })
        });
    zones.chain(channels)
}

pub(super) fn readings() -> impl Iterator<Item = Reading> {
    readings_at(
        Path::new("/sys/class/thermal"),
        Path::new("/sys/class/hwmon"),
    )
}

pub(super) fn preferred(
    readings: impl Iterator<Item = Reading>,
) -> Option<(CpuTemperatureSource, f64)> {
    // On multi-socket machines report the hottest package. The same maximum
    // gives a stable, meaningful fallback for per-core sensors.
    readings
        .filter_map(|r| Some((r.source?, r.celsius)))
        .max_by(|a, b| a.0.cmp(&b.0).then(a.1.total_cmp(&b.1)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use CpuTemperatureSource::*;

    #[test]
    fn sensor_labels_match_their_driver_and_measurement() {
        assert_eq!(source("coretemp", "Package id 0"), Some(Package));
        assert_eq!(source("coretemp", "Core 12"), Some(HottestCore));
        assert_eq!(source("soc_dts1", "soc_dts1"), Some(Soc));
        assert_eq!(source("k10temp", "Tdie"), Some(Die));
        assert_eq!(source("k10temp", "Tctl"), None);
        assert_eq!(source("k10temp", "Tccd1"), None);
        assert_eq!(source("coretemp", "coretemp"), None);
        assert_eq!(source("acpitz", "Core 0"), None);
        assert_eq!(source("nvme", "Package id 0"), None);
    }

    #[test]
    fn prefers_packages_across_both_kernel_interfaces_then_hottest_core() {
        let root =
            std::env::temp_dir().join(format!("elysium-cpu-temperature-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let thermal = root.join("thermal");
        let hwmon = root.join("hwmon");
        let zone = thermal.join("thermal_zone1");
        let intel = hwmon.join("hwmon3");
        let amd = hwmon.join("hwmon4");
        for dir in [&zone, &intel, &amd] {
            fs::create_dir_all(dir).unwrap();
        }
        let observe = || preferred(readings_at(&thermal, &hwmon));
        fs::write(amd.join("name"), "k10temp\n").unwrap();
        fs::write(amd.join("temp1_label"), "Tctl\n").unwrap();
        fs::write(amd.join("temp1_input"), "89000\n").unwrap();
        assert_eq!(observe(), None);
        fs::write(zone.join("type"), "soc_dts0\n").unwrap();
        fs::write(zone.join("temp"), "65000\n").unwrap();
        assert_eq!(observe(), Some((Soc, 65.0)));
        fs::write(amd.join("temp2_label"), "Tdie\n").unwrap();
        fs::write(amd.join("temp2_input"), "55100\n").unwrap();
        assert_eq!(observe(), Some((Die, 55.1)));
        fs::write(intel.join("name"), "coretemp\n").unwrap();
        for (channel, label, temp) in [
            (5, "Core 3", "57000"),
            (2, "Core 0", "62000"),
            (7, "Core 5", "invalid"),
        ] {
            fs::write(intel.join(format!("temp{channel}_label")), label).unwrap();
            fs::write(intel.join(format!("temp{channel}_input")), temp).unwrap();
        }
        assert_eq!(observe(), Some((HottestCore, 62.0)));
        fs::write(intel.join("temp1_label"), "Package id 0\n").unwrap();
        fs::write(intel.join("temp1_input"), "49000\n").unwrap();
        assert_eq!(observe(), Some((Package, 49.0)));
        fs::write(zone.join("type"), "x86_pkg_temp\n").unwrap();
        assert_eq!(observe(), Some((Package, 65.0)));
        fs::write(zone.join("temp"), "200000\n").unwrap();
        assert_eq!(observe(), Some((Package, 49.0)));
        fs::remove_dir_all(&root).unwrap();
    }
}
