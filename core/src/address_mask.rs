//! Keeps e-mail addresses out of the core's log.

/// `text` with `***` in place of every e-mail address, whoever's: a mail server's refusal quotes the recipient's
/// in angle brackets, bare, with a quoted local part, in the letters of any language, or within a link, where
/// the `@` is encoded. Rather more than an address is covered than a part of one left.
pub fn without_addresses(text: &str) -> String {
    let mut masked = String::with_capacity(text.len());
    // What is before `kept_to` is in `masked`; the signs before `looked_to` are none of an address.
    let (mut kept_to, mut looked_to) = (0, 0);
    while let Some(found) = text[looked_to..].find(['@', '%', '+']) {
        let at = looked_to + found;
        let Some(sign) = ["@", "%40", "+40"]
            .into_iter()
            .find(|sign| text[at..].starts_with(sign))
        else {
            looked_to = at + 1;
            continue;
        };
        let after = &text[at + sign.len()..];
        let (local, domain) = (local_part(&text[kept_to..at]), domain(after));
        let end = at + sign.len() + domain.len();
        if local.is_empty() && domain.is_empty() {
            masked.push_str(&text[kept_to..end]);
        } else {
            masked.push_str(&text[kept_to..at - local.len()]);
            masked.push_str("***");
        }
        (kept_to, looked_to) = (end, end);
    }
    masked + &text[kept_to..]
}

/// The local part of an address at the end of `text`, up to its `@`.
fn local_part(text: &str) -> &str {
    if let Some(quoted) = text.strip_suffix('"') {
        // Within the quotes a backslash takes the next character as it is.
        let escaped = |quote: usize| {
            let backslashes = quoted[..quote].bytes().rev().take_while(|b| *b == b'\\');
            backslashes.count() % 2 == 1
        };
        let quotes = || quoted.match_indices('"').map(|(place, _)| place);
        // A server may escape the quotes themselves: the first is as good then.
        let opening = quotes().rfind(|quote| !escaped(*quote));
        if let Some(opening) = opening.or_else(|| quotes().next()) {
            return &text[opening..];
        }
    }
    let ends = |c: char| c.is_whitespace() || c.is_control() || "<>()[],;:\"".contains(c);
    let start = text.rfind(ends).map_or(0, |last| {
        last + text[last..].chars().next().map_or(0, char::len_utf8)
    });
    text[start..].trim_start_matches('\'')
}

/// The domain of an address at the start of `text`, after its `@`.
fn domain(text: &str) -> &str {
    // An IP address in square brackets.
    if let Some(literal) = text.strip_prefix('[')
        && let Some(end) = literal.find(|c: char| !(c.is_ascii_alphanumeric() || ".:".contains(c)))
        && literal[end..].starts_with(']')
    {
        return &text[..end + 2];
    }
    let ends = |c: char| match c {
        '-' | '.' | '_' => false,
        c if c.is_ascii() => !c.is_ascii_alphanumeric(),
        c => c.is_whitespace() || c.is_control(),
    };
    let end = text.find(ends).unwrap_or(text.len());
    text[..end].trim_end_matches(['.', '-'])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_covered_however_a_refusal_quotes_them() {
        for (said, logged) in [
            (
                "permanent error (550): 5.1.1 <ada@brightfield.test>: Recipient address rejected: User unknown",
                "permanent error (550): 5.1.1 <***>: Recipient address rejected: User unknown",
            ),
            ("no mailbox ada@brightfield.test.", "no mailbox ***."),
            (
                "ada@brightfield.test... User unknown",
                "***... User unknown",
            ),
            (
                "'ada.o'neil+help@brightfield.test' is full",
                "'***' is full",
            ),
            (
                "\"Ada Ferrini\" <ada@brightfield.test>, bruno@brightfield.test;lena@oakmont.test",
                "\"Ada Ferrini\" <***>, ***;***",
            ),
            (
                "\"ada@brightfield.test\" <ada@brightfield.test>",
                "\"***\" <***>",
            ),
            (
                r#"to <"ada \"the\" ferrini"@brightfield.test> refused"#,
                "to <***> refused",
            ),
            (
                r#"to <\"ada ferrini\"@brightfield.test> refused"#,
                r"to <\***> refused",
            ),
            ("RCPT TO:<ada@[192.0.2.7]> refused", "RCPT TO:<***> refused"),
            ("100% +4 ada@brightfield.test", "100% +4 ***"),
            ("<àda@brîghtfield.test> <用户@例子.test>", "<***> <***>"),
            (
                "see https://mail.example.com/why?id=ada%40brightfield.test&ip=192.0.2.7",
                "see https:***&ip=192.0.2.7",
            ),
            ("rfc822;ada+40brightfield.test", "rfc822;***"),
            ("ada@relay@brightfield.test", "******"),
            (
                "wait 5 @ most, or call +40 now",
                "wait 5 @ most, or call +40 now",
            ),
            ("no address, à, \"quoted\"", "no address, à, \"quoted\""),
            ("@", "@"),
            ("", ""),
        ] {
            assert_eq!(without_addresses(said), logged, "{said}");
        }
    }
}
