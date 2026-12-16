use clap::CommandFactory;
use serde_json::{Map, Value};
use xipher::Info;

use crate::cli::Cli;

pub(crate) fn print_subcommand_help(name: &str) {
    let mut cmd = Cli::command();
    if let Some(sub) = cmd.find_subcommand_mut(name) {
        let _ = sub.print_help();
    }
    println!();
}

pub(crate) fn to_json_string<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".to_string())
}

pub(crate) fn fail(err: impl std::fmt::Display, json_format: bool) -> ! {
    if json_format {
        let mut m = Map::new();
        m.insert("error".into(), Value::String(err.to_string()));
        eprintln!("{}", to_json_string(&Value::Object(m)));
    } else {
        eprintln!("{err}");
    }
    std::process::exit(1);
}

#[cfg(unix)]
pub(crate) fn format_local_rfc3339(input: &str) -> Option<String> {
    let dt = chrono::DateTime::parse_from_rfc3339(input).ok()?;
    let ts = dt.timestamp() as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let ok = unsafe { !libc::localtime_r(&ts, &mut tm).is_null() };
    if !ok {
        return None;
    }
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let hour = tm.tm_hour;
    let hour12 = if hour % 12 == 0 { 12 } else { hour % 12 };
    let ampm = if hour < 12 { "AM" } else { "PM" };
    let zone = if tm.tm_zone.is_null() {
        String::new()
    } else {
        unsafe { std::ffi::CStr::from_ptr(tm.tm_zone) }
            .to_string_lossy()
            .to_string()
    };
    let month = MONTHS.get(tm.tm_mon as usize).copied().unwrap_or("");
    Some(format!(
        "{:02} {} {:04} {:02}:{:02}:{:02} {} {}",
        tm.tm_mday,
        month,
        tm.tm_year + 1900,
        hour12,
        tm.tm_min,
        tm.tm_sec,
        ampm,
        zone
    ))
}

#[cfg(not(unix))]
pub(crate) fn format_local_rfc3339(input: &str) -> Option<String> {
    chrono::DateTime::parse_from_rfc3339(input).ok().map(|dt| {
        dt.with_timezone(&chrono::Local)
            .format("%d %b %Y %I:%M:%S %p %Z")
            .to_string()
    })
}

pub(crate) fn show_version_info(json_format: bool) {
    let info = Info::current();
    if json_format {
        println!("{}", to_json_string(&info));
        return;
    }
    let committed_at = format_local_rfc3339(&info.built_at).unwrap_or_default();
    println!("{}", info.art);
    println!("{}", info.description);
    println!("-------------------------------------------------");
    let fields = [
        ("Version", info.version),
        ("Built At", committed_at),
        ("Release", info.release_url),
        ("Git Commit", info.full_commit),
        ("Web", info.web),
        ("Platform", info.platform),
        ("Rust Version", info.rust_version),
    ];
    let width = fields
        .iter()
        .map(|(label, _)| label.len())
        .max()
        .unwrap_or(0);
    for (label, value) in fields {
        println!("{label:<width$} : {value}");
    }
}
