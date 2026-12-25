//! On-demand CPU attribution. Never reads command arguments or environment.
use super::*;
use std::{collections::BTreeMap, sync::Mutex};

static CACHE: Mutex<Option<(Instant, Value)>> = Mutex::new(None);
#[derive(Clone)]
struct Process {
    name: String,
    started: u64,
    ticks: u64,
}

fn process(input: &str) -> Option<Process> {
    let (prefix, tail) = input.rsplit_once(") ")?;
    let name = prefix.split_once('(')?.1;
    let fields: Vec<_> = tail.split_whitespace().collect();
    Some(Process {
        name: name.chars().filter(|c| !c.is_control()).take(64).collect(),
        started: fields.get(19)?.parse().ok()?,
        ticks: fields
            .get(11)?
            .parse::<u64>()
            .ok()?
            .checked_add(fields.get(12)?.parse().ok()?)?,
    })
}
fn processes() -> BTreeMap<u32, Process> {
    let mut values = BTreeMap::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return values;
    };
    for entry in entries.flatten().take(8192) {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if let Some(value) = fs::read_to_string(entry.path().join("stat"))
            .ok()
            .as_deref()
            .and_then(process)
        {
            values.insert(pid, value);
        }
    }
    values
}
fn attributed(
    before: &BTreeMap<u32, Process>,
    after: BTreeMap<u32, Process>,
    total: u64,
) -> Vec<Value> {
    if total == 0 {
        return Vec::new();
    }
    let mut values: Vec<_> = after
        .into_iter()
        .filter_map(|(pid, value)| {
            let old = before.get(&pid)?;
            if old.started != value.started {
                return None;
            }
            let delta = value.ticks.checked_sub(old.ticks)?;
            Some((delta, pid, value.name))
        })
        .collect();
    values.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    values.into_iter().take(12).map(|(ticks, pid, name)| serde_json::json!({"pid":pid,"name":name,"cpuPercent":((ticks as f64 / total as f64) * 1000.0).round() / 10.0})).collect()
}
fn temperatures() -> Vec<Value> {
    temperature::readings().take(64).map(|sensor| {
        serde_json::json!({"source":sensor.path, "label":sensor.label, "celsius":sensor.celsius})
    }).collect()
}
pub(super) fn snapshot() -> Result<Value, ProviderError> {
    let mut cache = CACHE
        .lock()
        .map_err(|_| invalid("performance observation unavailable"))?;
    if let Some((at, value)) = cache.as_ref()
        && at.elapsed() < Duration::from_secs(3)
    {
        return Ok(value.clone());
    }
    let cpu = |text: &str| parse_cpu_stat(text).ok_or_else(|| invalid("CPU counters unavailable"));
    let before = cpu(&read_required("/proc/stat")?)?;
    let processes_before = processes();
    let start = Instant::now();
    thread::sleep(SAMPLE_INTERVAL);
    let after_text = read_required("/proc/stat")?;
    let after = cpu(&after_text)?;
    let process_after = processes();
    let total = after
        .total
        .checked_sub(before.total)
        .ok_or_else(|| invalid("CPU counters reset"))?;
    let value = serde_json::json!({"schemaVersion":1,"sampleMilliseconds":start.elapsed().as_millis() as u64,
        "cpuPercent":cpu_usage_percent(before,after),"cpuCount":after_text.lines().filter(|line| line.strip_prefix("cpu").is_some_and(|rest| rest.as_bytes().first().is_some_and(u8::is_ascii_digit))).count(),
        "normalization":"wholeMachine100Percent","processes":attributed(&processes_before, process_after, total),"temperatures":temperatures()});
    *cache = Some((Instant::now(), value.clone()));
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn process_stat_handles_parentheses_and_reused_process_ids() {
        let stat = |started, user, kernel| {
            format!(
                "42 (a ) worker) S 1 0 0 0 0 0 0 0 0 0 {user} {kernel} 0 0 0 0 1 0 {started} 0 0"
            )
        };
        let before = process(&stat(100, 10, 2)).unwrap();
        assert_eq!(before.name, "a ) worker");
        assert_eq!(before.ticks, 12);
        let values = BTreeMap::from([(42, before.clone())]);
        assert!(
            attributed(
                &values,
                BTreeMap::from([(42, process(&stat(101, 100, 2)).unwrap())]),
                100
            )
            .is_empty()
        );
        let result = attributed(
            &values,
            BTreeMap::from([(42, process(&stat(100, 30, 2)).unwrap())]),
            100,
        );
        assert_eq!(result[0]["cpuPercent"], 20.0);
        assert!(!result[0].to_string().contains("commandLine"));
    }
}
