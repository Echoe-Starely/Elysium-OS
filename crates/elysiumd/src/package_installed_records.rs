//! Borrow record slices from the original database without per-line collections.
//! Each caller retains its existing empty-line or whitespace-line separator rule.
pub(crate) fn records<'a>(
    database: &'a str,
    separator: impl Fn(&str) -> bool + 'a,
) -> impl Iterator<Item = &'a str> {
    let mut lines = database.lines();
    std::iter::from_fn(move || {
        let mut start = None;
        for line in lines.by_ref() {
            let offset = line.as_ptr() as usize - database.as_ptr() as usize;
            if separator(line) {
                if let Some(start) = start {
                    return Some(&database[start..offset]);
                }
            } else if start.is_none() {
                start = Some(offset);
            }
        }
        start.map(|start| &database[start..])
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn contents(database: &str, whitespace: bool) -> Vec<Vec<&str>> {
        records(database, move |line| {
            if whitespace {
                line.trim().is_empty()
            } else {
                line.is_empty()
            }
        })
        .map(|record| record.lines().collect())
        .collect()
    }
    #[test]
    fn preserves_crlf_repeated_separators_and_unterminated_last_record() {
        assert_eq!(
            contents("\r\nP:demo\r\nV:1\r\n\r\n\r\nP:other\r\nV:2", true),
            vec![vec!["P:demo", "V:1"], vec!["P:other", "V:2"]]
        );
        for value in ["", "\n", "\r\n\r\n"] {
            assert!(contents(value, true).is_empty());
        }
        assert_eq!(contents("P:demo\n\n", false), vec![vec!["P:demo"]]);
        assert_eq!(contents("P:demo\n", false), vec![vec!["P:demo"]]);
        assert_eq!(contents("P:demo", false), vec![vec!["P:demo"]]);
    }
    #[test]
    fn preserves_the_callers_distinct_whitespace_separator_rules() {
        let value = "P:demo\n \t\nP:other\n\nP:last";
        assert_eq!(
            contents(value, true),
            vec![vec!["P:demo"], vec!["P:other"], vec!["P:last"]]
        );
        assert_eq!(
            contents(value, false),
            vec![vec!["P:demo", " \t", "P:other"], vec!["P:last"]]
        );
        assert!(contents(" \t\r\n", true).is_empty());
        assert_eq!(contents(" \t\r\n", false), vec![vec![" \t"]]);
    }
    #[test]
    fn record_views_borrow_original_unicode_bytes() {
        let database = "\nP:démo\nZ:值\n\nP:other";
        let records = records(database, str::is_empty).collect::<Vec<_>>();
        assert_eq!(records, vec!["P:démo\nZ:值\n", "P:other"]);
        for record in records {
            let offset = record.as_ptr() as usize - database.as_ptr() as usize;
            assert_eq!(&database[offset..offset + record.len()], record);
            assert!(std::ptr::eq(database[offset..].as_ptr(), record.as_ptr()));
        }
    }
}
