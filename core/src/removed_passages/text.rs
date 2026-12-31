//! Texts with marks where passages were removed, and where else a text repeats a passage. Places in a text
//! are counted in characters (Unicode code points), from 0.

use std::ops::Range;

use mail_parser::{MessageParser, PartKind, html_to_text};
use unicode_normalization::char::{decompose_canonical, is_combining_mark};

use crate::proposals::UI_LANGUAGES;

/// What a stored text has where a passage was removed. It is a mark only at one of the text's
/// `removed_passages`: e-mail has this character by itself, as in the place of a picture.
const MARK: char = '\u{FFFC}';

/// How a mark reads in English, which is what the API gives in its place.
pub const REMOVED: &str = "[removed]";
const REMOVED_IN_ITALIAN: &str = "[rimosso]";

/// How a mark reads in the language with that tag: in English for one the product does not speak.
pub fn word_in(language: &str) -> &'static str {
    match language {
        "it" => REMOVED_IN_ITALIAN,
        _ => REMOVED,
    }
}

/// Turns a text as it is stored, with the places of its marks, into the one the API gives: each mark reads
/// [`REMOVED`], and `marks` says where each of those starts, so that whoever shows the text can tell them
/// from the same word typed by someone, and say it in the reader's language. A text cut before some of its
/// marks has those before the cut.
pub fn show(text: &mut String, marks: &mut Vec<i32>) {
    if marks.is_empty() {
        return;
    }
    let mut shown = String::with_capacity(text.len() + marks.len() * REMOVED.len());
    let mut length = 0;
    let mut places = Vec::with_capacity(marks.len());
    let mut left = marks.iter().copied().peekable();
    for (place, c) in (0..).zip(text.chars()) {
        if left.next_if_eq(&place).is_some() {
            places.push(length);
            shown.push_str(REMOVED);
            length += REMOVED.len() as i32;
        } else {
            shown.push(c);
            length += 1;
        }
    }
    (*text, *marks) = (shown, places);
}

/// A text as it is stored, with its marks as `language` says them, for who gets the words alone.
pub fn read_in(language: &str, text: &str, marks: &[i32]) -> String {
    let mut left = marks.iter().copied().peekable();
    let mut read = String::with_capacity(text.len());
    for (place, c) in (0..).zip(text.chars()) {
        match left.next_if_eq(&place) {
            Some(_) => read.push_str(word_in(language)),
            None => read.push(c),
        }
    }
    read
}

/// A stored text, with the places of its marks in ascending order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    chars: Vec<char>,
    marks: Vec<i32>,
}

impl Stored {
    pub fn new(text: &str, marks: Vec<i32>) -> Stored {
        Stored {
            chars: text.chars().collect(),
            marks,
        }
    }

    pub fn text(&self) -> String {
        self.chars.iter().collect()
    }

    pub fn marks(&self) -> &[i32] {
        &self.marks
    }

    fn is_mark(&self, place: usize) -> bool {
        self.marks.binary_search(&(place as i32)).is_ok()
    }

    /// How many characters the mark at `place` has: one as it is stored, or those of the word it reads in one
    /// of the languages, which a text has that quotes it.
    fn mark_at(&self, place: usize) -> Option<usize> {
        if self.is_mark(place) {
            return Some(1);
        }
        if self.chars[place] != '[' {
            return None;
        }
        UI_LANGUAGES.iter().find_map(|language| {
            let word = word_in(language);
            let length = word.chars().count();
            let there = self.chars.get(place..place + length)?;
            there.iter().copied().eq(word.chars()).then_some(length)
        })
    }

    /// Where `passage` is, when the text as the API gives it ([`show`]) has it from `start` on. It takes a
    /// mark whole or not at all.
    pub fn find(&self, start: usize, passage: &str) -> Option<Range<usize>> {
        let (mut shown, mut from) = (0, 0);
        while shown < start && from < self.chars.len() {
            shown += if self.is_mark(from) { REMOVED.len() } else { 1 };
            from += 1;
        }
        if shown != start {
            return None;
        }
        let (mut rest, mut to) = (passage, from);
        while !rest.is_empty() {
            let c = *self.chars.get(to)?;
            rest = if self.is_mark(to) {
                rest.strip_prefix(REMOVED)?
            } else {
                rest.strip_prefix(c)?
            };
            to += 1;
        }
        Some(from..to)
    }

    /// Whether there is something to remove at `place`: more than spaces and marks.
    pub fn has_words(&self, place: &Range<usize>) -> bool {
        place
            .clone()
            .any(|at| !self.chars[at].is_whitespace() && !self.is_mark(at))
    }

    /// The text with one mark in place of each of `places`, which are in order and apart.
    pub fn without(&self, places: &[Range<usize>]) -> Stored {
        let mut kept = Stored {
            chars: Vec::with_capacity(self.chars.len()),
            marks: Vec::new(),
        };
        let mut next = 0;
        for place in places
            .iter()
            .cloned()
            .chain(std::iter::once(self.chars.len()..self.chars.len()))
        {
            for at in next..place.start {
                if self.is_mark(at) {
                    kept.marks.push(kept.chars.len() as i32);
                }
                kept.chars.push(self.chars[at]);
            }
            if !place.is_empty() {
                kept.marks.push(kept.chars.len() as i32);
                kept.chars.push(MARK);
            }
            next = place.end;
        }
        kept
    }
}

/// How many characters in a row, of the passage and around it, make another text a repeat of the same
/// one, and no text of its own that has the same words.
const REPEATED: usize = 20;

/// How many characters what is between two marks of a passage has, to be looked for by itself wherever it
/// is: shorter ones are words as "and", which every text has.
const TELLING: usize = 4;

/// A text as it is compared with others: without its spaces and the `>` that quote its lines, which e-mail
/// changes when it quotes, as it ends the lines elsewhere; with each accent apart from its letter; and with
/// [`MARK`] for each mark, also for one that somebody else's program quotes as the words it reads.
struct Bare {
    text: String,
    /// For each character of `text`, where it starts there, in bytes, and the places of the whole text it
    /// is made of.
    at: Vec<(usize, Range<usize>)>,
}

impl Bare {
    fn of(whole: &Stored) -> Bare {
        let mut bare = Bare {
            text: String::with_capacity(whole.chars.len()),
            at: Vec::with_capacity(whole.chars.len()),
        };
        let mut line_starts = true;
        let mut place = 0;
        while place < whole.chars.len() {
            let c = whole.chars[place];
            let mark = whole.mark_at(place);
            let end = place + mark.unwrap_or(1);
            if mark.is_some() {
                line_starts = false;
                bare.push(MARK, place..end);
            } else if c == '\n' {
                line_starts = true;
            } else if !c.is_whitespace() && !(line_starts && c == '>') {
                line_starts = false;
                decompose_canonical(c, |part| bare.push(part, place..end));
            }
            place = end;
        }
        bare
    }

    fn push(&mut self, c: char, places: Range<usize>) {
        self.at.push((self.text.len(), places));
        self.text.push(c);
    }

    /// The bytes of what is at `places` of the whole text; as many as none when nothing is left of it.
    fn bytes(&self, places: &Range<usize>) -> Range<usize> {
        let first = self.at.partition_point(|(_, at)| at.start < places.start);
        let end = self.at.partition_point(|(_, at)| at.start < places.end);
        let start_of = |nth: usize| self.at.get(nth).map_or(self.text.len(), |&(byte, _)| byte);
        start_of(first)..start_of(end.max(first))
    }

    /// The places in the whole text of the characters at `bytes`, with what is between them.
    fn places(&self, bytes: Range<usize>) -> Range<usize> {
        let first = self.at.partition_point(|&(byte, _)| byte < bytes.start);
        let end = self.at.partition_point(|&(byte, _)| byte < bytes.end);
        self.at[first].1.start..self.at[end - 1].1.end
    }
}

/// A passage with what is around it in its text, to know the same one elsewhere. One that was selected over
/// earlier marks is looked for whole and, as another text may still have what those took the place of, by
/// each run of words between them.
#[derive(Clone)]
pub struct Passage {
    runs: Vec<Run>,
}

/// Where a text has the words of a passage, each with those before it.
#[derive(Clone, Copy, PartialEq, PartialOrd)]
enum Found {
    /// With what is around them in the passage's own text, or quoted.
    Repeated,
    /// Also apart from that, in whole words.
    Said,
    /// Also inside longer words.
    Inside,
}

#[derive(Clone)]
struct Run {
    words: String,
    /// The characters before it, the nearest first, and those after it.
    before: Vec<char>,
    after: Vec<char>,
    /// Whether it is looked for also where only its words are the same.
    telling: bool,
}

impl Run {
    fn at(bare: &Bare, bytes: Range<usize>, telling: bool) -> Run {
        let (before, after) = (&bare.text[..bytes.start], &bare.text[bytes.end..]);
        Run {
            words: bare.text[bytes].to_owned(),
            before: before.chars().rev().take(REPEATED).collect(),
            after: after.chars().take(REPEATED).collect(),
            telling,
        }
    }

    /// Adds to `found` where `text`, which `bare` is made of, has the run as `wanted` says.
    fn find(&self, text: &Stored, bare: &Bare, wanted: Found, found: &mut Vec<Range<usize>>) {
        for (byte, words) in bare.text.match_indices(&self.words) {
            let rest = &bare.text[byte + words.len()..];
            // The letter it ends with has an accent there.
            if rest.chars().next().is_some_and(is_combining_mark) {
                continue;
            }
            let same = |around: &[char], there: &mut dyn Iterator<Item = char>| {
                around
                    .iter()
                    .zip(there)
                    .take_while(|(a, b)| *a == b)
                    .count()
            };
            let before = same(&self.before, &mut bare.text[..byte].chars().rev());
            let after = same(&self.after, &mut rest.chars());
            let place = bare.places(byte..byte + words.len());
            let all = before == self.before.len() && after == self.after.len();
            if words.chars().count() + before + after >= REPEATED
                || all && is_quoted(&text.chars, place.start)
                || self.telling
                    && (wanted == Found::Inside
                        || wanted == Found::Said && in_whole_words(&text.chars, &place))
            {
                found.push(place);
            }
        }
    }
}

impl Passage {
    /// The passage at `place` of `text`. Of marks alone, and of what somebody typed as one, nothing is
    /// looked for: every text has the same.
    pub fn of(text: &Stored, place: &Range<usize>) -> Passage {
        let bare = Bare::of(text);
        let whole = bare.bytes(place);
        let mut between = Vec::new();
        let mut start = whole.start;
        for run in bare.text[whole.clone()].split(MARK) {
            if !run.is_empty() {
                between.push(start..start + run.len());
            }
            start += run.len() + MARK.len_utf8();
        }
        let mut runs = Vec::new();
        if !between.is_empty() {
            runs.push(Run::at(&bare, whole.clone(), true));
        }
        if between.first() != Some(&whole) {
            runs.extend(between.into_iter().map(|bytes| {
                let telling = bare.text[bytes.clone()].chars().count() >= TELLING;
                Run::at(&bare, bytes, telling)
            }));
        }
        Passage { runs }
    }

    /// Where `text` repeats the text of the passage, as an e-mail does that quotes it: at least
    /// [`REPEATED`] characters are the same there, or on a quoted line all there are.
    pub fn repeated_in(&self, text: &Stored) -> Vec<Range<usize>> {
        self.found(text, Found::Repeated)
    }

    /// The same, and wherever else `text` has the passage in whole words.
    pub fn said_in(&self, text: &Stored) -> Vec<Range<usize>> {
        self.found(text, Found::Said)
    }

    /// Whether `text` has the passage anywhere, inside a longer word too.
    pub fn is_inside(&self, text: &Stored) -> bool {
        !self.found(text, Found::Inside).is_empty()
    }

    /// In order, and apart.
    fn found(&self, text: &Stored, wanted: Found) -> Vec<Range<usize>> {
        let bare = Bare::of(text);
        let mut found = Vec::new();
        for run in &self.runs {
            run.find(text, &bare, wanted, &mut found);
        }
        found.sort_by_key(|place| place.start);
        found.dedup_by(|next, last| {
            let touches = next.start <= last.end;
            if touches {
                last.end = last.end.max(next.end);
            }
            touches
        });
        found
    }

    /// Whether the e-mail `original` says the passage in one of its texts, which are more than the one the
    /// core reads from it: those of the messages it forwards as well. Of its HTML counts what is read there,
    /// with the links and what is said of the pictures, and not how it is written.
    pub fn said_in_original(&self, original: &[u8]) -> bool {
        let said = |text: &str| !self.said_in(&Stored::new(text, Vec::new())).is_empty();
        // One that nobody can read cannot be told not to have it.
        MessageParser::default()
            .parse(original)
            .is_none_or(|message| {
                message.parts().any(|part| match part.kind() {
                    PartKind::Text => part.text().is_some_and(|text| said(&text)),
                    PartKind::Html => part.text().is_some_and(|html| {
                        // A tag as those of a cell or a block sets words apart, which the text of the HTML
                        // joins; one inside a word does not hide it, as spaces are not compared.
                        said(&html_to_text(&html.replace('<', " <")))
                            || read_attributes(&html)
                                .into_iter()
                                .any(|value| said(value) || said(&html_to_text(value)))
                    }),
                    _ => false,
                })
            })
    }
}

/// The attributes of HTML whose value somebody reads, or follows.
const READ_ATTRIBUTES: [&str; 5] = ["alt", "aria-label", "href", "src", "title"];

/// The values of the [`READ_ATTRIBUTES`] in the tags of `html`, as they are written there.
fn read_attributes(html: &str) -> Vec<&str> {
    let mut values = Vec::new();
    let mut rest = html;
    while let Some((_, tag)) = rest.split_once('<') {
        rest = tag;
        if let Some(comment) = tag.strip_prefix("!--") {
            rest = comment.split_once("-->").map_or("", |(_, after)| after);
            continue;
        }
        if !tag.starts_with(|c: char| c.is_ascii_alphabetic()) {
            continue;
        }
        let ends_name = |c: char| c.is_ascii_whitespace() || matches!(c, '/' | '>' | '=');
        rest = rest.trim_start_matches(|c| !ends_name(c));
        loop {
            rest = rest
                .trim_start_matches(|c: char| c.is_ascii_whitespace() || matches!(c, '/' | '='));
            if rest.is_empty() || rest.starts_with('>') {
                break;
            }
            let (name, after) = rest.split_at(rest.find(ends_name).unwrap_or(rest.len()));
            rest = after;
            let Some(value) = after.trim_ascii_start().strip_prefix('=') else {
                continue;
            };
            let value = value.trim_ascii_start();
            let quote = value.chars().next().filter(|c| matches!(c, '"' | '\''));
            let (value, after) = match quote {
                // One that never ends is no value.
                Some(quote) => value[1..].split_once(quote).unwrap_or_default(),
                None => value.split_at(
                    value
                        .find(|c: char| c.is_ascii_whitespace() || c == '>')
                        .unwrap_or(value.len()),
                ),
            };
            rest = after;
            if READ_ATTRIBUTES
                .iter()
                .any(|read| name.eq_ignore_ascii_case(read))
            {
                values.push(value);
            }
        }
    }
    values
}

/// Whether the line `place` is on starts with a `>`.
fn is_quoted(text: &[char], place: usize) -> bool {
    let line = text[..place]
        .iter()
        .rposition(|&c| c == '\n')
        .map_or(0, |end| end + 1);
    let first = text[line..].iter().find(|c| !c.is_whitespace());
    first == Some(&'>')
}

/// Whether no word goes on before or after what is at `place`.
fn in_whole_words(text: &[char], place: &Range<usize>) -> bool {
    let goes_on = |inside: usize, outside: Option<usize>| {
        text[inside].is_alphanumeric()
            && outside
                .and_then(|at| text.get(at))
                .is_some_and(|c| c.is_alphanumeric())
    };
    !goes_on(place.start, place.start.checked_sub(1)) && !goes_on(place.end - 1, Some(place.end))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored(text: &str) -> Stored {
        Stored::new(text, Vec::new())
    }

    /// The text once `passage`, there where it is first, is removed, as the API gives it.
    fn removed(text: &Stored, passage: &str) -> (String, Vec<i32>) {
        let (mut shown, mut marks) = (text.text(), text.marks().to_vec());
        show(&mut shown, &mut marks);
        let start = shown[..shown.find(passage).unwrap()].chars().count();
        let left = text.without(&[text.find(start, passage).unwrap()]);
        shown_of(&left)
    }

    fn shown_of(text: &Stored) -> (String, Vec<i32>) {
        let (mut shown, mut marks) = (text.text(), text.marks().to_vec());
        show(&mut shown, &mut marks);
        (shown, marks)
    }

    #[test]
    fn only_the_passage_goes_from_a_text_with_characters_of_every_size() {
        for (text, passage, left, mark) in [
            ("a b c", "b", "a [removed] c", 2),
            (
                "🧑‍🔧 è qui\r\npw: caffè☕!",
                "caffè☕",
                "🧑‍🔧 è qui\r\npw: [removed]!",
                15,
            ),
            // An accent apart from its letter.
            ("Rene\u{301} is ill", "Rene\u{301}", "[removed] is ill", 0),
            ("one\r\ntwo\r\nthree", "two\r\nthree", "one\r\n[removed]", 5),
            ("all of it", "all of it", "[removed]", 0),
        ] {
            assert_eq!(
                removed(&stored(text), passage),
                (left.to_owned(), vec![mark])
            );
        }
    }

    #[test]
    fn a_mark_is_told_apart_from_the_same_characters_written_by_someone() {
        let text = stored("[removed] \u{FFFC} pin 1234 [removed]");
        let left = text.without(&[text.find(16, "1234").unwrap()]);
        let (shown, marks) = shown_of(&left);
        assert_eq!(shown, "[removed] \u{FFFC} pin [removed] [removed]");
        assert_eq!(marks, [16]);
        // What was typed is a passage as any other.
        let again = left.without(&[left.find(0, "[removed]").unwrap()]);
        assert_eq!(shown_of(&again).1, [0, 16]);
    }

    #[test]
    fn a_mark_is_taken_whole_or_not_at_all() {
        let text = stored("ab 12 cd 34 ef");
        let once = text.without(&[text.find(3, "12").unwrap()]);
        assert_eq!(once.find(5, "emoved] cd"), None);
        assert_eq!(once.find(3, "[remo"), None);
        assert_eq!(once.find(12, "xx"), None);
        assert_eq!(once.find(99, "cd"), None);
        let place = once.find(0, "ab [removed] cd").unwrap();
        assert_eq!(
            shown_of(&once.without(&[place])),
            ("[removed] 34 ef".to_owned(), vec![0])
        );
        let only_the_mark = once.find(2, " [removed] ").unwrap();
        assert!(!once.has_words(&only_the_mark));
    }

    #[test]
    fn a_text_cut_before_a_mark_has_those_before_the_cut() {
        let (mut text, mut marks) = ("a\u{FFFC}b".to_owned(), vec![1, 40]);
        show(&mut text, &mut marks);
        assert_eq!((text.as_str(), marks), ("a[removed]b", vec![1]));
    }

    /// A language the UI speaks has a word of its own: a new one is given it.
    #[test]
    fn every_language_of_the_ui_has_its_word() {
        for tag in UI_LANGUAGES {
            assert_eq!(*tag == "en", word_in(tag) == REMOVED, "{tag}");
        }
    }

    #[test]
    fn each_language_has_its_word() {
        for (language, read) in [
            ("en", "a [removed]"),
            ("it", "a [rimosso]"),
            ("fr", "a [removed]"),
        ] {
            assert_eq!(read_in(language, "a \u{FFFC}", &[2]), read);
        }
    }

    /// How often `other` repeats, and says, `passage` of `text`.
    fn elsewhere(text: &str, passage: &str, other: &str) -> (usize, usize) {
        let text = stored(text);
        let start = text.text().find(passage).unwrap();
        let start = text.text()[..start].chars().count();
        let place = text.find(start, passage).unwrap();
        let passage = Passage::of(&text, &place);
        let other = stored(other);
        (
            passage.repeated_in(&other).len(),
            passage.said_in(&other).len(),
        )
    }

    #[test]
    fn a_text_that_quotes_the_passage_is_told_from_one_with_the_same_words() {
        let text = "Good morning,\nmy password is hunter2, can you try?";
        for (other, repeated, said) in [
            // As an e-mail quotes it, ending the lines elsewhere, or without quoting marks.
            (
                "Done.\n> Good morning, my password is\n> hunter2, can you try?",
                1,
                1,
            ),
            (
                "Done.\n\nFrom: Ada\nmy password is hunter2, can you try?",
                1,
                1,
            ),
            ("I tried hunter2 and it works.", 0, 1),
            ("I tried hunter22 and it works.", 0, 0),
        ] {
            assert_eq!(
                elsewhere(text, "hunter2", other),
                (repeated, said),
                "{other}"
            );
        }
        // Too short to be known by its length.
        assert_eq!(elsewhere("pin 1234", "1234", "Ok.\n> pin 1234"), (1, 1));
        assert_eq!(elsewhere("pin 1234", "1234", "Ok. pin 1234"), (0, 1));
        // Over several lines, quoted.
        let lines = "Here:\nVia Roma 1\n20100 Milano\nThanks";
        let quoted = stored("Seen.\n> Here:\n> Via Roma 1\n> 20100 Milano\n> Thanks");
        let of = stored(lines);
        let place = of.find(6, "Via Roma 1\n20100 Milano").unwrap();
        let found = Passage::of(&of, &place).repeated_in(&quoted);
        assert_eq!(
            shown_of(&quoted.without(&found)).0,
            "Seen.\n> Here:\n> [removed]\n> Thanks"
        );
    }

    /// Accents written as one character or apart from their letter are the same.
    #[test]
    fn an_accent_is_the_same_however_it_is_written() {
        assert_eq!(
            elsewhere("It is Rene\u{301}", "Rene\u{301}", "Call Ren\u{e9}!"),
            (0, 1)
        );
        assert_eq!(
            elsewhere("It is Ren\u{e9}", "Ren\u{e9}", "Call Rene\u{301}!"),
            (0, 1)
        );
        assert_eq!(elsewhere("It is Rene", "Rene", "Call Ren\u{e9}!"), (0, 0));
        assert_eq!(elsewhere("It is Rene", "Rene", "Call Rene\u{301}!"), (0, 0));
    }

    /// What somebody typed as a mark is removed where it is, and says nothing of another text.
    #[test]
    fn a_mark_alone_is_found_nowhere_else() {
        assert_eq!(
            elsewhere("So [removed] it is", "[removed]", "> So [removed] it is"),
            (0, 0)
        );
    }

    /// Of the HTML of an e-mail counts what somebody reads, not how it is written.
    #[test]
    fn an_original_says_what_is_read_in_it() {
        let of = stored("The code is red");
        let passage = Passage::of(&of, &of.find(12, "red").unwrap());
        for (html, said) in [
            ("<p>It is <b>red</b></p>", true),
            ("<p>It is r&#101;d</p>", true),
            // What is apart on the page is apart, and what a tag is inside of is one word.
            (
                "<table><tr><td>CODE</td><td>red</td><td>9</td></tr></table>",
                true,
            ),
            ("<div>code</div><div>red</div><div>thanks</div>", true),
            ("<ul><li>one<li>red</ul>", true),
            ("<p>It is r<b>ed</b></p>", true),
            ("<td>CODE</td><td>r<b>ed</b></td><td>9</td>", true),
            ("<div>code</div><div>redder</div>", false),
            ("<img width=1 alt='Code: red'>", true),
            (
                "<a href=\"https://portal.example.com/?code=red&amp;x=1\">Here</a>",
                true,
            ),
            ("<a\nTITLE = red>Here</a>", true),
            ("<p style=\"color:red\">Hello</p>", false),
            ("<font color=red>Hello</font>", false),
            ("<style>p { color: red }</style><p>Hello</p>", false),
            ("<red alt><p class='red' / =red>Hello", false),
            ("<!-- <img alt=red> --><p>Hello</p>", false),
            ("<img alt='re", false),
        ] {
            let original = format!("Content-Type: text/html\r\n\r\n{html}\r\n");
            assert_eq!(
                passage.said_in_original(original.as_bytes()),
                said,
                "{html}"
            );
        }
    }
}
