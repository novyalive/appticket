//! A ZIP file of a few files the core has made, as they are: nothing is compressed, so that it takes no
//! library. What it holds has names the core gives it, never one from outside.

use time::OffsetDateTime;

/// The version of the format that reads it, 2.0, and the system whose permissions each file has: Unix.
const NEEDED: u16 = 20;
const MADE_BY: u16 = (3 << 8) | NEEDED;
/// A regular file that its owner alone reads and writes.
const PERMISSIONS: u32 = 0o100_600 << 16;
/// The names are in UTF-8.
const FLAGS: u16 = 1 << 11;
const STORED: u16 = 0;

/// A ZIP file with `files`, each a name and its content, changed `at`, by its own clock: in parts, one after the
/// other, so that no content is copied. Together they have to stay below 4 GB, which the format counts up to.
pub fn stored(
    files: Vec<(&'static str, Vec<u8>)>,
    at: OffsetDateTime,
) -> anyhow::Result<Vec<Vec<u8>>> {
    let size: usize = files.iter().map(|(_, content)| content.len() + 256).sum();
    anyhow::ensure!(u32::try_from(size).is_ok(), "too large for a ZIP file");
    let (mut parts, mut directory) = (Vec::new(), Vec::new());
    let count = files.len() as u16;
    let mut from = 0u32;
    let (time, day) = written(at);
    for (name, content) in files {
        let length = content.len() as u32;
        // What the file and its line in the directory both say of it.
        let mut told = Vec::new();
        for short in [NEEDED, FLAGS, STORED, time, day] {
            told.extend(short.to_le_bytes());
        }
        for long in [checksum(&content), length, length] {
            told.extend(long.to_le_bytes());
        }
        // The length of the name, and of more about the file, which has none.
        told.extend((name.len() as u16).to_le_bytes());
        told.extend(0u16.to_le_bytes());

        let header = [b"PK\x03\x04", &*told, name.as_bytes()].concat();

        directory.extend(b"PK\x01\x02");
        directory.extend(MADE_BY.to_le_bytes());
        directory.extend(&told);
        // No comment, the first disk, and nothing of whether it is a text.
        directory.extend([0; 6]);
        directory.extend(PERMISSIONS.to_le_bytes());
        directory.extend(from.to_le_bytes());
        directory.extend(name.as_bytes());
        from += header.len() as u32 + length;
        parts.extend([header, content]);
    }
    let length = directory.len() as u32;
    directory.extend(b"PK\x05\x06");
    directory.extend([0; 4]);
    directory.extend(count.to_le_bytes());
    directory.extend(count.to_le_bytes());
    directory.extend(length.to_le_bytes());
    directory.extend(from.to_le_bytes());
    directory.extend([0; 2]);
    parts.push(directory);
    Ok(parts)
}

/// The time and the day of `at` as the format writes them: to two seconds, from 1980 on.
fn written(at: OffsetDateTime) -> (u16, u16) {
    let time =
        u16::from(at.hour()) << 11 | u16::from(at.minute()) << 5 | u16::from(at.second() / 2);
    let year = (at.year().clamp(1980, 2107) - 1980) as u16;
    (
        time,
        year << 9 | u16::from(u8::from(at.month())) << 5 | u16::from(at.day()),
    )
}

/// The CRC-32 that the format checks a file with.
fn checksum(content: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut table = [0; 256];
        let mut byte = 0;
        while byte < 256 {
            let (mut value, mut bit) = (byte as u32, 0);
            while bit < 8 {
                value = (value >> 1) ^ if value & 1 == 1 { 0xEDB8_8320 } else { 0 };
                bit += 1;
            }
            table[byte] = value;
            byte += 1;
        }
        table
    };
    !content.iter().fold(u32::MAX, |sum, byte| {
        (sum >> 8) ^ TABLE[((sum ^ u32::from(*byte)) & 0xFF) as usize]
    })
}

/// The files of a ZIP file made by [`stored`], by its directory, each checked against what it says of it.
#[cfg(test)]
pub(crate) fn opened(zip: &[u8]) -> Vec<(String, Vec<u8>)> {
    let short = |at: usize| usize::from(u16::from_le_bytes([zip[at], zip[at + 1]]));
    let long = |at: usize| u32::from_le_bytes(zip[at..at + 4].try_into().unwrap());
    let end = zip.len() - 22;
    assert_eq!(&zip[end..end + 4], b"PK\x05\x06");
    let mut at = long(end + 16) as usize;
    assert_eq!(at + long(end + 12) as usize, end);
    let mut files = Vec::new();
    for _ in 0..short(end + 10) {
        assert_eq!(&zip[at..at + 4], b"PK\x01\x02");
        let named = short(at + 28);
        let name = &zip[at + 46..at + 46 + named];
        let file = long(at + 42) as usize;
        assert_eq!(&zip[file..file + 4], b"PK\x03\x04");
        assert_eq!(zip[file + 4..file + 30], zip[at + 6..at + 32]);
        assert_eq!(&zip[file + 30..file + 30 + named], name);
        let from = file + 30 + named;
        let content = &zip[from..from + long(at + 24) as usize];
        assert_eq!(checksum(content), long(at + 16));
        files.push((String::from_utf8(name.to_vec()).unwrap(), content.to_vec()));
        at += 46 + named;
    }
    assert_eq!(at, end);
    files
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;

    #[test]
    fn the_checksum_is_the_one_of_the_format() {
        // The value that the catalogues of checksums give for these digits.
        assert_eq!(checksum(b"123456789"), 0xCBF4_3926);
        assert_eq!(checksum(b""), 0);
    }

    #[test]
    fn a_file_has_what_was_put_in_it() {
        let files = vec![("a.html", b"<p>".to_vec()), ("b.json", Vec::new())];
        let zip = stored(files, datetime!(2027-03-04 05:06:07 UTC))
            .unwrap()
            .concat();
        let there = opened(&zip);
        assert_eq!(there[0], ("a.html".to_owned(), b"<p>".to_vec()));
        assert_eq!(there[1], ("b.json".to_owned(), Vec::new()));
        // 05:06:06 and 4 March, 47 years after 1980.
        assert_eq!(zip[10..14], [0xC3, 0x28, 0x64, 0x5E]);
    }
}
