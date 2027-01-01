//! The CSV files that the core makes for agents to save, and what they need so that a spreadsheet opens
//! them as they were meant.

use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use utoipa::ToSchema;

use crate::error::{Result, rule};
use crate::working_time::TimeZone;

/// The largest file made for agents to save, in bytes: over a hundred thousand tickets. It is made in
/// memory, so that the connection to the database goes back before the agent's browser reads any of it,
/// however slowly.
pub const MAX_BYTES: usize = 32 * 1024 * 1024;

/// What Excel tells a file in UTF-8 by: it puts it at the start of its own "CSV UTF-8" files.
pub const BYTE_ORDER_MARK: &[u8] = b"\xEF\xBB\xBF";

/// The signs a formula starts with, and their wide forms, which some spreadsheets take for them.
const SIGNS: [char; 8] = [
    '=', '+', '-', '@', '\u{FF1D}', '\u{FF0B}', '\u{FF0D}', '\u{FF20}',
];

/// `text`, which comes from outside, as the cell that holds it: with an apostrophe before each sign that
/// would start a formula, so that it stays a text. That is at the start of the text and after whatever a
/// spreadsheet may split cells on: which one it goes by is its own setting, not the file's, and quotes
/// inside a cell do not keep it from splitting there. Blanks and quotes before the sign change nothing.
pub fn as_text(text: &str) -> String {
    let mut written = String::with_capacity(text.len());
    let mut a_cell_may_start = true;
    for c in text.chars() {
        if a_cell_may_start && SIGNS.contains(&c) {
            written.push('\'');
        }
        written.push(c);
        a_cell_may_start = splits(c) || (a_cell_may_start && (is_blank(c) || c == '"'));
    }
    written
}

/// Whether a spreadsheet may take `c` for the end of a cell: tabs and line ends are control characters.
fn splits(c: char) -> bool {
    c.is_control() || matches!(c, ',' | ';' | '|' | '\u{2028}' | '\u{2029}')
}

/// Whether `c` is white space, or not seen at all.
fn is_blank(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{200B}'..='\u{200F}' | '\u{2060}' | '\u{FEFF}')
}

/// A language of the agents' UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
#[schema(as = SpreadsheetLanguage)]
pub enum Language {
    En,
    It,
}

impl Language {
    pub const ALL: [Language; 2] = [Language::En, Language::It];

    pub fn named(tag: &str) -> Option<Language> {
        Language::ALL
            .into_iter()
            .find(|language| language.tag() == tag)
    }

    pub fn tag(self) -> &'static str {
        match self {
            Language::En => "en",
            Language::It => "it",
        }
    }

    pub fn decimal_separator(self) -> char {
        match self {
            Language::En => '.',
            Language::It => ',',
        }
    }
}

impl From<crate::portal::Language> for Language {
    fn from(language: crate::portal::Language) -> Language {
        match language {
            crate::portal::Language::En => Language::En,
            crate::portal::Language::It => Language::It,
        }
    }
}

/// An instant as a cell has it: by the clock of `zone`, with what that is ahead of UTC by, to the second.
pub fn instant(zone: &TimeZone, at: OffsetDateTime) -> Result<String> {
    Ok(zone.local(at)?.replace_nanosecond(0)?.format(&Rfc3339)?)
}

/// A file for an agent to save.
pub struct Saved {
    /// Of letters, digits and `-_.` alone.
    pub name: String,
    /// In parts, one after the other, so that none is copied to put them together.
    pub content: Vec<Vec<u8>>,
}

/// A CSV file as it is written for agents to save: separated by semicolons, its columns named in the
/// first row, and never larger than [`MAX_BYTES`].
pub struct CsvFile(csv::Writer<Vec<u8>>);

impl CsvFile {
    pub fn new(columns: impl IntoIterator<Item = &'static str>) -> Result<CsvFile> {
        let mut csv = csv::WriterBuilder::new()
            .delimiter(b';')
            .terminator(csv::Terminator::CRLF)
            .from_writer(BYTE_ORDER_MARK.to_vec());
        csv.write_record(columns)?;
        Ok(CsvFile(csv))
    }

    /// Writes a row. A file that grows too large is refused: `or_else` says what makes it smaller,
    /// beside a shorter period.
    pub fn write(&mut self, cells: &[String], or_else: &str) -> Result<()> {
        self.0.write_record(cells)?;
        if self.0.get_ref().len() > MAX_BYTES {
            return rule(format!(
                "the file would be larger than {} MB, the most the help desk makes: choose a shorter \
                 period, or {or_else}",
                MAX_BYTES / (1024 * 1024)
            ));
        }
        Ok(())
    }

    pub fn content(self) -> Result<Vec<u8>> {
        Ok(self
            .0
            .into_inner()
            .map_err(csv::IntoInnerError::into_error)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proposals::UI_LANGUAGES;

    /// A language the UI speaks is one the file can be asked for in, so that a new one gets its separator
    /// of decimals.
    #[test]
    fn every_language_of_the_ui_is_known() {
        for tag in UI_LANGUAGES {
            assert_eq!(Language::named(tag).unwrap().tag(), *tag);
        }
        assert_eq!(Language::named("xx"), None);
    }

    #[test]
    fn a_sign_that_would_start_a_formula_has_an_apostrophe_before_it() {
        for (text, written) in [
            ("=1+1", "'=1+1"),
            ("+1", "'+1"),
            ("-1", "'-1"),
            ("@SUM(A1)", "'@SUM(A1)"),
            (" =1", " '=1"),
            ("\t=1", "\t'=1"),
            ("\r\n+1", "\r\n'+1"),
            ("\u{A0}+1", "\u{A0}'+1"),
            ("\u{FEFF}=1", "\u{FEFF}'=1"),
            ("\u{200B}=1", "\u{200B}'=1"),
            ("\u{FF1D}1", "'\u{FF1D}1"),
            ("\"=1", "\"'=1"),
            ("Door, =1", "Door, '=1"),
            ("Door;-1", "Door;'-1"),
            ("Door\t+1", "Door\t'+1"),
            ("Door|@1", "Door|'@1"),
            ("Door\n\"\" =1,=2", "Door\n\"\" '=1,'=2"),
        ] {
            assert_eq!(as_text(text), written);
        }
        // Elsewhere a sign starts no cell.
        for text in [
            "",
            "Printer",
            "a=1",
            "5 - 3 = 2",
            "Door, the 2-3",
            "x\"=1",
            "'=1",
            ",'=1",
        ] {
            assert_eq!(as_text(text), text);
        }
    }
}
