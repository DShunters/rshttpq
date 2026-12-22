//! Minimal structured logger (stdout, ISO-8601 UTC timestamps).
//!
//! No external crates: the calendar conversion is implemented by hand
//! (Howard Hinnant's `civil_from_days` algorithm). Request bodies are never
//! logged (OWASP A02/A09). Each record is emitted with a single `writeln!`
//! so concurrent threads do not interleave partial lines.

use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

/// Returns the current UTC time formatted as ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn iso8601_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    civil_from_days(secs / 86_400, secs % 86_400)
}

/// Convert (days since 1970-01-01, seconds within the day) to an ISO-8601 string.
fn civil_from_days(days: u64, secs_of_day: u64) -> String {
    // `days` is the current calendar offset (a few thousand); it always fits in i64.
    let days_i64 = i64::try_from(days).unwrap_or(i64::MAX);
    let (year, month, day) = days_to_ymd(days_i64);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day / 60) % 60;
    let second = secs_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Hinnant's `civil_from_days`; valid for all dates representable as `i64` days.
fn days_to_ymd(z_days: i64) -> (i64, u32, u32) {
    let z = z_days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(0); // [1, 31]
    let m = u32::try_from(mp + if mp < 10 { 3 } else { -9 }).unwrap_or(0); // [1, 12]
    let y = y + i64::from(m <= 2);
    (y, m, d)
}

fn emit(level: &str, msg: &str) {
    let line = format!("[{}] {} {}", iso8601_now(), level, msg);
    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    // Best-effort: a logging failure must not abort the proxy.
    let _ = writeln!(handle, "{line}");
}

/// Log an informational message.
pub fn info(msg: &str) {
    emit("INFO", msg);
}

/// Log a warning.
pub fn warn(msg: &str) {
    emit("WARN", msg);
}

/// Log an error.
pub fn error(msg: &str) {
    emit("ERROR", msg);
}

/// Emit a structured audit record as `key=value` pairs (OWASP A09).
///
/// `fields` is a slice of `(key, value)` pairs. The timestamp and the `audit`
/// marker are prepended. Callers must not pass request bodies.
pub fn audit(fields: &[(&str, &str)]) {
    let mut line = String::with_capacity(96 + fields.len() * 16);
    line.push_str(&iso8601_now());
    line.push_str(" audit");
    for (k, v) in fields {
        line.push(' ');
        line.push_str(k);
        line.push('=');
        line.push_str(v);
    }
    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    let _ = writeln!(handle, "{line}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_epoch_dates() {
        // 1970-01-01T00:00:00Z
        assert_eq!(civil_from_days(0, 0), "1970-01-01T00:00:00Z");
        // 1970-01-02T03:04:05Z
        assert_eq!(
            civil_from_days(1, 3 * 3600 + 4 * 60 + 5),
            "1970-01-02T03:04:05Z"
        );
        // 2000-02-29 (leap day): day index for 2000-02-29.
        assert_eq!(days_to_ymd(11_016), (2000, 2, 29));
        // 1999-12-31
        assert_eq!(days_to_ymd(10_956), (1999, 12, 31));
    }

    #[test]
    fn iso8601_shape() {
        let s = iso8601_now();
        // YYYY-MM-DDTHH:MM:SSZ -> 20 chars, fixed separators.
        assert_eq!(s.len(), 20);
        assert_eq!(&s[4..5], "-");
        assert_eq!(&s[7..8], "-");
        assert_eq!(&s[10..11], "T");
        assert_eq!(&s[19..20], "Z");
    }
}
