//! The page of an export that a person reads: one HTML file that loads nothing, neither from the network nor from
//! the other files, and runs nothing. Whatever was written by somebody goes in as text ([`as_text`]), never as
//! markup, and never inside a tag.

use time::{Month, OffsetDateTime};

use super::words::Words;
use crate::error::Result;
use crate::removed_passages::{REMOVED, word_in};
use crate::spreadsheet::Language;
use crate::working_time::TimeZone;

/// What the browser may do with the page, should it ever have something that [`as_text`] let through: nothing but
/// the style it has here.
const POLICY: &str =
    "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'";

const STYLE: &str = "\
:root{color-scheme:light dark}\
body{font:1rem/1.5 system-ui,sans-serif;max-width:50rem;margin:0 auto;padding:1.5rem 1rem}\
h1{font-size:1.6rem;line-height:1.25}h2{font-size:1.3rem;margin-top:2.5rem}h3{font-size:1.1rem}\
dt{font-weight:600}dd{margin:0 0 .6rem}ul{margin:0;padding-left:1.2rem}\
article,.warning{border:1px solid;border-radius:.4rem;padding:.1rem 1rem .8rem;margin:1rem 0}\
.warning{border-width:3px}\
.message{border-top:1px solid;padding-top:.6rem;margin-top:.9rem}\
.by{margin:0}.text{white-space:pre-wrap;overflow-wrap:anywhere}\
h1,h2,h3,dd,.by{overflow-wrap:anywhere}";

/// A page as it is written, in the language of who reads it and by the clock of `zone`.
pub struct Page {
    html: String,
    pub words: &'static Words,
    language: Language,
    zone: TimeZone,
}

impl Page {
    pub fn new(language: Language, zone: TimeZone, title: &str) -> Page {
        let title = as_text(title);
        let html = format!(
            "<!DOCTYPE html>\n<html lang=\"{}\">\n<head>\n<meta charset=\"utf-8\">\n\
             <meta http-equiv=\"Content-Security-Policy\" content=\"{POLICY}\">\n\
             <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
             <title>{title}</title>\n<style>{STYLE}</style>\n</head>\n<body>\n<main>\n<h1>{title}</h1>\n",
            language.tag()
        );
        Page {
            html,
            words: Words::of(language),
            language,
            zone,
        }
    }

    /// The clock it is written by.
    pub fn zone_name(&self) -> &str {
        self.zone.name()
    }

    pub fn language(&self) -> Language {
        self.language
    }

    /// How many bytes it has so far.
    pub fn len(&self) -> usize {
        self.html.len()
    }

    pub fn end(mut self) -> Vec<u8> {
        self.html.push_str("</main>\n</body>\n</html>\n");
        self.html.into_bytes()
    }

    pub fn section(&mut self, title: &str) {
        self.line("h2", "", title);
    }

    pub fn paragraph(&mut self, words: &str) {
        self.line("p", "", words);
    }

    /// What is to be read before all the rest.
    pub fn warning(&mut self, words: &str) {
        self.html.push_str("<div class=\"warning\">\n");
        self.paragraph(words);
        self.html.push_str("</div>\n");
    }

    /// Names with what each is, leaving out those with nothing.
    pub fn details(&mut self, details: &[(&str, Vec<String>)]) {
        self.html.push_str("<dl>\n");
        for (name, values) in details {
            if values.is_empty() {
                continue;
            }
            self.line("dt", "", name);
            for value in values {
                self.line("dd", "", value);
            }
        }
        self.html.push_str("</dl>\n");
    }

    /// Begins what belongs together under `title`, until [`Page::end_part`].
    pub fn part(&mut self, title: &str) {
        self.html.push_str("<article>\n");
        self.line("h3", "", title);
    }

    pub fn end_part(&mut self) {
        self.html.push_str("</article>\n");
    }

    /// What somebody wrote, under the lines `by`, which say who and when. Each of `marks` is where the text has a removed
    /// passage, as [`crate::removed_passages::show`] leaves them.
    pub fn written(&mut self, by: &[String], body: &str, marks: &[i32]) {
        self.html.push_str("<div class=\"message\">\n");
        for line in by {
            self.line("p", " class=\"by\"", line);
        }
        self.text(body, marks);
        self.html.push_str("</div>\n");
    }

    /// A text of several lines, as [`Page::written`] has it.
    pub fn text(&mut self, body: &str, marks: &[i32]) {
        self.html.push_str("<div class=\"text\" dir=\"auto\">");
        let mut chars = body.chars();
        let mut place = 0;
        for mark in marks {
            let before = usize::try_from(*mark).unwrap_or(0).saturating_sub(place);
            let words: String = chars.by_ref().take(before).collect();
            self.html.push_str(&as_text(&words));
            let (word, length) = (word_in(self.language.tag()), REMOVED.chars().count());
            self.html
                .push_str(&format!("<strong>{}</strong>", as_text(word)));
            chars.by_ref().take(length).for_each(drop);
            place += before + length;
        }
        self.html.push_str(&as_text(chars.as_str()));
        self.html.push_str("</div>\n");
    }

    /// `words`, which may be somebody's, alone in the element `tag` with these `attributes`.
    fn line(&mut self, tag: &str, attributes: &str, words: &str) {
        let words = as_text(words);
        self.html
            .push_str(&format!("<{tag}{attributes}><bdi>{words}</bdi></{tag}>\n"));
    }

    /// An instant as it is read: `4 March 2027, 15:06`.
    pub fn instant(&self, at: OffsetDateTime) -> Result<String> {
        let at = self.zone.local(at)?;
        let day = self.day(at.date());
        Ok(format!("{day}, {:02}:{:02}", at.hour(), at.minute()))
    }

    pub fn day_of(&self, at: OffsetDateTime) -> Result<String> {
        Ok(self.day(self.zone.local(at)?.date()))
    }

    /// A day with its name, before which Italian needs no article: `Thursday 14 January 2027`.
    pub fn day_of_the_week(&self, day: time::Date) -> String {
        let name = self.words.weekdays[usize::from(day.weekday().number_days_from_monday())];
        format!("{name} {}", self.day(day))
    }

    fn day(&self, day: time::Date) -> String {
        let month =
            self.words.months[usize::from(u8::from(day.month()) - u8::from(Month::January))];
        format!("{} {month} {}", day.day(), day.year())
    }
}

/// `words` as the text of an HTML page: whatever they have reads as it was written, and nothing of it is markup.
/// A character that does not show, and that a browser may take for something else, has a sign in its place.
fn as_text(words: &str) -> String {
    let mut safe = String::with_capacity(words.len());
    for c in words.chars() {
        match c {
            '&' => safe.push_str("&amp;"),
            '<' => safe.push_str("&lt;"),
            '>' => safe.push_str("&gt;"),
            '"' => safe.push_str("&quot;"),
            '\'' => safe.push_str("&#39;"),
            '\r' => {}
            '\n' | '\t' => safe.push(c),
            c if c.is_control() => safe.push('\u{FFFD}'),
            c => safe.push(c),
        }
    }
    safe
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(language: Language) -> Page {
        Page::new(language, TimeZone::named("Europe/Rome").unwrap(), "Ada")
    }

    fn written(language: Language, body: &str, marks: &[i32]) -> String {
        let mut page = page(language);
        let from = page.html.len();
        page.written(&["Ada".to_owned()], body, marks);
        page.html.split_off(from)
    }

    #[test]
    fn what_was_written_is_never_markup() {
        let body = "<script>alert(1)</script>\r\n<img src=x onerror='a()'>\u{1b}&amp;\"";
        let html = written(Language::En, body, &[]);
        assert!(
            html.contains(
                "dir=\"auto\">&lt;script&gt;alert(1)&lt;/script&gt;\n\
                 &lt;img src=x onerror=&#39;a()&#39;&gt;\u{FFFD}&amp;amp;&quot;</div>"
            ),
            "{html}"
        );
    }

    /// The same word that somebody wrote is not a mark, and reads as it was written.
    #[test]
    fn a_removed_passage_reads_as_removed_in_the_language() {
        let body = "è [removed], not [removed]: [removed]";
        let html = written(Language::It, body, &[2, 28]);
        assert!(
            html.contains(
                ">è <strong>[rimosso]</strong>, not [removed]: <strong>[rimosso]</strong></div>"
            ),
            "{html}"
        );
    }

    #[test]
    fn an_instant_is_read_by_the_clock_of_the_zone() {
        let at = time::macros::datetime!(2026-12-31 23:05 UTC);
        let read = |language| page(language).instant(at).unwrap();
        assert_eq!(read(Language::En), "1 January 2027, 00:05");
        assert_eq!(read(Language::It), "1 gennaio 2027, 00:05");
    }
}
