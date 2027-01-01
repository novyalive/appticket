//! An entry of the activity record as syslog messages (RFC 5424).
//!
//! The entry travels as structured data, under one SD-ID, with the names the API gives its values;
//! what it does not have is left out. The severity is that of its kind.
//!
//! No text of an entry ends a message, a value or a line: `"`, `\` and `]` are escaped as the RFC
//! says, and control characters are written as JSON writes them, `\n` or `\u0085`. In `before` and
//! `after`, which are JSON, that is still the same JSON. The free text of a message is ASCII, without
//! anything of the entry but its kind, so that it needs no byte order mark.

use std::fmt::Write;

use serde::Serialize;
use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::SecurityRecordEntry;
use super::categories::SyslogSeverity;

/// "security/authorization messages", the second of the two: the one that is by custom for what not
/// everybody may read.
const FACILITY: u8 = 10;

/// What sends the messages.
const APP_NAME: &str = "hd-core";

/// The type of message. The kinds are not used here: a MSGID has at most 32 characters.
const MSGID: &str = "security_record";

/// The type of the message that a server is tried with.
const TEST_MSGID: &str = "security_record_test";

/// The name of the structured data. After the `@` goes the private enterprise number of whoever defined
/// it. The project has none: 32473 is the one reserved for documentation (RFC 5612), which nobody has.
const SD_ID: &str = "hd-security-record@32473";

/// The longest message, in octets: a little under the 8192 that RFC 5425 says every server should take,
/// as rsyslog takes 8096 unless it is set up otherwise. A server cuts a longer one, makes two of it or
/// closes the connection upon it, so that an entry that needs more goes in several.
const LONGEST: usize = 8000;

/// What the messages say they come from: the host of `public_url` (HD_PUBLIC_URL), which agents open, or
/// `-` without it. The name of the machine is another one each time a container starts.
pub fn hostname(public_url: Option<&str>) -> String {
    public_url
        .and_then(|url| url::Url::parse(url.trim()).ok())
        .and_then(|url| match url.host()? {
            url::Host::Domain(name) => Some(name.to_owned()),
            url::Host::Ipv4(address) => Some(address.to_string()),
            url::Host::Ipv6(address) => Some(address.to_string()),
        })
        .filter(|host| {
            (1..=255).contains(&host.len()) && host.bytes().all(|b| b.is_ascii_graphic())
        })
        .unwrap_or_else(|| "-".to_owned())
}

/// The messages that say `entry` as they go over a connection.
pub fn frames(entry: &SecurityRecordEntry, hostname: &str) -> String {
    messages(entry, hostname)
        .iter()
        .map(|message| frame(message))
        .collect()
}

/// The message that a server is tried with, at `now`, as it goes over a connection: no entry of the record,
/// of its own type and with no structured data.
pub fn test_frame(now: OffsetDateTime, hostname: &str) -> String {
    let priority = u16::from(FACILITY) * 8 + SyslogSeverity::Informational as u16;
    let at = timestamp(now);
    frame(&format!(
        "<{priority}>1 {at} {hostname} {APP_NAME} - {TEST_MSGID} - \
         security record: test message, no entry of the record"
    ))
}

/// `message` after its length ("octet counting"), so that nothing in it can end it.
fn frame(message: &str) -> String {
    format!("{} {message}", message.len())
}

/// `at` with microseconds at most, as many digits as RFC 5424 allows and the database keeps.
fn timestamp(at: OffsetDateTime) -> String {
    at.replace_nanosecond(at.microsecond() * 1000)
        .ok()
        .and_then(|at| at.format(&Rfc3339).ok())
        .unwrap_or_else(|| "-".to_owned())
}

/// The messages that say `entry`, from `hostname`: one, or several when it is longer than a message may
/// be. Each of these has everything but the values before and after, `part` and `parts`, and a piece of
/// those values: the pieces of `before`, put together in the order of the parts, are the whole of it,
/// and so are those of `after`.
fn messages(entry: &SecurityRecordEntry, hostname: &str) -> Vec<String> {
    let kind = word(entry.kind);
    let at = timestamp(entry.at);
    let priority = u16::from(FACILITY) * 8 + entry.severity as u16;
    let header = format!("<{priority}>1 {at} {hostname} {APP_NAME} - {MSGID}");

    let limits = |limits: &Vec<_>| limits.iter().map(word).collect::<Vec<_>>().join(",");
    let mut fixed = String::new();
    for (name, value) in [
        ("id", Some(entry.id.to_string())),
        ("category", Some(word(entry.category))),
        ("kind", Some(kind.clone())),
        ("by_whom", Some(word(entry.by_whom))),
        ("by_agent_id", entry.by_agent_id.map(|id| id.to_string())),
        ("by_name", entry.by_name.clone()),
        ("address", entry.address.clone()),
        ("concerns", Some(word(entry.concerns))),
        ("concerns_id", entry.concerns_id.map(|id| id.to_string())),
        ("concerns_name", entry.concerns_name.clone()),
        ("sign_in_method", entry.sign_in_method.map(word)),
        ("refused_for", entry.refused_for.as_ref().map(limits)),
        (
            "known_browser",
            entry.known_browser.map(|known| known.to_string()),
        ),
    ] {
        if let Some(value) = value {
            let escaped: String = value.chars().map(escaped).collect();
            let _ = write!(fixed, " {name}=\"{escaped}\"");
        }
    }
    let message = |values: &str, part: Option<(usize, usize)>| match part {
        None => format!("{header} [{SD_ID}{fixed}{values}] security record: {kind}"),
        Some((part, parts)) => format!(
            "{header} [{SD_ID}{fixed} part=\"{part}\" parts=\"{parts}\"{values}] \
             security record: {kind} (part {part} of {parts})"
        ),
    };

    let values: Vec<(&str, String)> = [("before", &entry.before), ("after", &entry.after)]
        .into_iter()
        .filter_map(|(name, values)| Some((name, values.as_ref()?.to_string())))
        .collect();
    let only = message(&pieces(&values, usize::MAX).concat(), None);
    if only.len() <= LONGEST {
        return vec![only];
    }
    // The names in an entry are cut to 255 characters, so that thousands of octets are left for the
    // values; no entry has as many parts as this makes room for.
    let room = LONGEST.saturating_sub(message("", Some((9999, 9999))).len());
    let pieces = pieces(&values, room);
    let parts = pieces.len();
    let part = |(n, piece): (usize, &String)| message(piece, Some((n + 1, parts)));
    pieces.iter().enumerate().map(part).collect()
}

/// `values` as SD-PARAMs, in pieces of at most `room` octets: a value that does not fit in what is left
/// of one goes on in the next, under the same name. One piece at least, and one character at least in
/// each.
fn pieces(values: &[(&str, String)], room: usize) -> Vec<String> {
    let mut full = Vec::new();
    let mut piece = String::new();
    for (name, value) in values {
        let mut open = false;
        for character in value.chars().map(escaped) {
            // With what opens the value, unless it is open, and the `"` that closes it.
            let opening = if open { 0 } else { name.len() + 3 };
            if !piece.is_empty() && piece.len() + opening + character.len() + 1 > room {
                if open {
                    piece.push('"');
                }
                full.push(std::mem::take(&mut piece));
                open = false;
            }
            if !open {
                let _ = write!(piece, " {name}=\"");
                open = true;
            }
            piece.push_str(&character);
        }
        if open {
            piece.push('"');
        }
    }
    full.push(piece);
    full
}

/// A character of a value, as a PARAM-VALUE holds it.
fn escaped(character: char) -> String {
    match character {
        '"' | '\\' | ']' => format!("\\{character}"),
        '\n' => r"\\n".to_owned(),
        '\r' => r"\\r".to_owned(),
        '\t' => r"\\t".to_owned(),
        // The two that are no control character and still end a line.
        c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') => {
            format!(r"\\u{:04x}", u32::from(c))
        }
        other => other.to_string(),
    }
}

/// A value of the API that is a word.
fn word(value: impl Serialize) -> String {
    match serde_json::to_value(value) {
        Ok(Value::String(word)) => word,
        _ => String::new(),
    }
}
