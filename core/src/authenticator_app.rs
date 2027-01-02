//! The codes of an authenticator app: RFC 6238, as the apps expect it, with HMAC-SHA-1, 6 digits and steps of
//! 30 seconds. Whose an app is, and which codes were taken, is for [`crate::two_step_sign_in`].

use std::fmt;

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use ring::hmac::{HMAC_SHA1_FOR_LEGACY_USE_ONLY, Key, sign};
use ring::rand::{SecureRandom, SystemRandom};
use time::OffsetDateTime;

/// How many digits a code has.
const DIGITS: usize = 6;
/// How long one is shown.
const STEP_SECONDS: i64 = 30;
/// How many steps before and after the one of now a code may be of, for a clock that is not quite right and the
/// time it takes to type it.
const TOLERANCE: i64 = 1;
/// As long as what HMAC-SHA-1 gives, which RFC 4226 recommends.
const KEY_BYTES: usize = 20;

/// The longest name of the help desk that goes in the address, in characters: an app has little room for it.
const ISSUER_CHARS: usize = 40;
/// And as the address writes it, where a letter that is not of the Latin alphabet takes from 6 to 12 characters:
/// each makes the QR code denser, and the name is there twice.
const ISSUER_WRITTEN: usize = 120;
/// The longest account that goes in it, as the address writes it: with the longest name and what else there is,
/// no more than the QR code of the page holds (`web/src/qrModules.ts`).
const ACCOUNT_WRITTEN: usize = ADDRESS_HOLDS - 2 * ISSUER_WRITTEN - 64;
/// How many bytes the largest QR code that the page makes holds.
const ADDRESS_HOLDS: usize = 666;

/// What an app makes its codes from, and the core checks them with.
pub struct AppKey(Vec<u8>);

// Never the key, wherever what holds it is written out.
impl fmt::Debug for AppKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AppKey(***)")
    }
}

impl AppKey {
    pub fn random() -> anyhow::Result<AppKey> {
        Ok(AppKey(random_bytes::<KEY_BYTES>()?.to_vec()))
    }

    pub fn from_bytes(bytes: Vec<u8>) -> AppKey {
        AppKey(bytes)
    }

    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// The key as it is typed in an app by hand.
    pub fn written(&self) -> String {
        base32(&self.0)
    }

    /// What the QR code says: the account of `email` at the help desk called `issuer`. What is not there, an
    /// app takes as it is here. However long the two are, it is no longer than a QR code holds: what is over is
    /// left out, whole characters at a time, of what the app only shows.
    pub fn address(&self, issuer: &str, email: &str) -> String {
        let issuer: String = issuer.trim().chars().take(ISSUER_CHARS).collect();
        let issuer = written_within(&issuer, ISSUER_WRITTEN);
        let account = written_within(email, ACCOUNT_WRITTEN);
        let key = self.written();
        format!("otpauth://totp/{issuer}:{account}?secret={key}&issuer={issuer}")
    }

    /// The step that `code` is of, when it is one of those taken at `now` and comes after `last`, that of the
    /// last code taken.
    pub fn step_of(&self, code: u32, now: OffsetDateTime, last: Option<i64>) -> Option<i64> {
        let now = now.unix_timestamp().div_euclid(STEP_SECONDS);
        (now - TOLERANCE..=now + TOLERANCE)
            .filter(|step| last.is_none_or(|last| *step > last))
            .find(|step| self.value(*step) % 10u32.pow(DIGITS as u32) == code)
    }

    /// What the code of `step` is the last digits of (RFC 4226, 5.3).
    fn value(&self, step: i64) -> u32 {
        let key = Key::new(HMAC_SHA1_FOR_LEGACY_USE_ONLY, &self.0);
        let hash = sign(&key, &step.to_be_bytes());
        let hash = hash.as_ref();
        let at = usize::from(hash[hash.len() - 1] & 0x0f);
        u32::from_be_bytes([hash[at] & 0x7f, hash[at + 1], hash[at + 2], hash[at + 3]])
    }

    /// The code an app shows at `now`.
    #[cfg(test)]
    pub fn code_at(&self, now: OffsetDateTime) -> String {
        let step = now.unix_timestamp().div_euclid(STEP_SECONDS);
        format!("{:06}", self.value(step) % 1_000_000)
    }

    /// The key that [`AppKey::written`] wrote.
    #[cfg(test)]
    pub fn read(written: &str) -> AppKey {
        let digit = |letter| BASE32.iter().position(|one| *one == letter).unwrap();
        let bits: Vec<usize> = (written.bytes().map(digit))
            .flat_map(|digit| (0..5).rev().map(move |bit| digit >> bit & 1))
            .collect();
        let byte = |bits: &[usize; 8]| bits.iter().fold(0, |byte, bit| byte << 1 | *bit as u8);
        AppKey(bits.as_chunks::<8>().0.iter().map(byte).collect())
    }
}

/// `text` as an address writes it, as many whole characters from its start as `most` holds.
fn written_within(text: &str, most: usize) -> String {
    // What no part of an address needs written otherwise.
    const AS_IT_IS: &AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'.')
        .remove(b'_')
        .remove(b'~');
    let (mut length, mut end) = (0, 0);
    for letter in text.chars() {
        length += utf8_percent_encode(letter.encode_utf8(&mut [0; 4]), AS_IT_IS)
            .map(str::len)
            .sum::<usize>();
        if length > most {
            break;
        }
        end += letter.len_utf8();
    }
    utf8_percent_encode(text[..end].trim_end(), AS_IT_IS).to_string()
}

/// What was typed as the code of an app, when it can be one: six digits, which an app shows with a space among
/// them.
pub fn typed(code: &str) -> Option<u32> {
    let digits: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    let is_code = digits.len() == DIGITS && digits.bytes().all(|c| c.is_ascii_digit());
    is_code.then(|| digits.parse().ok()).flatten()
}

pub fn random_bytes<const MANY: usize>() -> anyhow::Result<[u8; MANY]> {
    let mut bytes = [0; MANY];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| anyhow::anyhow!("the system gave no random number"))?;
    Ok(bytes)
}

/// The letters and digits of RFC 4648, 6, in which no two are mistaken for each other: neither 0 nor 1 is there.
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// `bytes` five bits at a time, without the padding, which apps do not expect.
pub fn base32(bytes: &[u8]) -> String {
    let bit = |at: usize| usize::from(bytes[at / 8] >> (7 - at % 8) & 1);
    let bits = bytes.len() * 8;
    (0..bits.div_ceil(5))
        .map(|digit| {
            let of_digit = (digit * 5..digit * 5 + 5).map(|at| if at < bits { bit(at) } else { 0 });
            char::from(BASE32[of_digit.fold(0, |value, bit| value << 1 | bit)])
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(second: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(second).unwrap()
    }

    /// RFC 6238, appendix B, for SHA-1: the time and the 8 digits published, of which an app shows the last 6.
    const PUBLISHED: [(i64, &str); 6] = [
        (59, "94287082"),
        (1_111_111_109, "07081804"),
        (1_111_111_111, "14050471"),
        (1_234_567_890, "89005924"),
        (2_000_000_000, "69279037"),
        (20_000_000_000, "65353130"),
    ];

    #[test]
    fn the_codes_are_those_published_with_rfc_6238() {
        let key = AppKey::from_bytes(b"12345678901234567890".to_vec());
        for (second, published) in PUBLISHED {
            let value = key.value(second / 30) % 100_000_000;
            assert_eq!(format!("{value:08}"), published, "{second}");
            let code = typed(&published[2..]).unwrap();
            assert_eq!(key.step_of(code, at(second), None), Some(second / 30));
        }
    }

    /// One step before and one after, each once: after a code is taken, none of its step or before is.
    #[test]
    fn a_code_is_taken_within_one_step_and_only_after_the_last_one() {
        let key = AppKey::from_bytes(b"12345678901234567890".to_vec());
        let code = typed("050471").unwrap();
        let (shown, step) = (1_111_111_110, 37_037_037);
        for (second, last, taken) in [
            (shown - 31, None, false),
            (shown - 30, None, true),
            (shown + 29, None, true),
            (shown + 59, None, true),
            (shown + 60, None, false),
            (shown, Some(step - 1), true),
            (shown, Some(step), false),
            (shown, Some(step + 1), false),
        ] {
            let found = key.step_of(code, at(second), last);
            assert_eq!(found, taken.then_some(step), "{second} {last:?}");
        }
    }

    /// RFC 4648, section 10, without the padding.
    #[test]
    fn a_key_is_written_as_the_published_examples_of_base32() {
        for (bytes, written) in [
            ("", ""),
            ("f", "MY"),
            ("fo", "MZXQ"),
            ("foo", "MZXW6"),
            ("foob", "MZXW6YQ"),
            ("fooba", "MZXW6YTB"),
            ("foobar", "MZXW6YTBOI"),
        ] {
            assert_eq!(base32(bytes.as_bytes()), written);
            assert_eq!(AppKey::read(written).bytes(), bytes.as_bytes());
        }
    }

    #[test]
    fn the_address_says_whose_account_it_is_and_at_which_help_desk() {
        let key = AppKey::from_bytes(b"foobar".to_vec());
        assert_eq!(
            key.address(" Brightfield: IT & più ", "ada+desk@example.com"),
            "otpauth://totp/Brightfield%3A%20IT%20%26%20pi%C3%B9:ada%2Bdesk%40example.com\
             ?secret=MZXW6YTBOI&issuer=Brightfield%3A%20IT%20%26%20pi%C3%B9"
        );
        let long = key.address(&"Oak ".repeat(20), "ada@example.com");
        assert!(
            long.ends_with(&"Oak%20".repeat(10).trim_end_matches("%20")),
            "{long}"
        );
    }

    /// The longest e-mail there can be, and longer, at a help desk of any name.
    #[test]
    fn the_address_is_never_longer_than_a_qr_code_holds() {
        let key = AppKey::random().unwrap();
        let longest = format!("{}@{}.example.com", "a".repeat(64), "b".repeat(177));
        assert_eq!(longest.len(), 254);
        let whole = "%40".to_owned() + &"b".repeat(177) + ".example.com?";
        for name in [
            "Brightfield IT, ",
            "Поддержка ",
            "北門資訊服務",
            "सहायता",
            "👩‍🔧",
        ] {
            let name = name.repeat(20);
            let address = key.address(&name, &longest);
            assert!(address.len() <= 666, "{} {address}", address.len());
            assert!(address.contains(&whole), "{address}");
            for account in ["ж".repeat(254), format!("{}@example.com", "+".repeat(254))] {
                let address = key.address(&name, &account);
                assert!(address.len() <= 666, "{} {address}", address.len());
                let read = percent_encoding::percent_decode_str(&address).decode_utf8();
                assert!(read.is_ok(), "cut within a character: {address}");
            }
        }
        // 13 of 9 characters each are 117.
        let chinese = key.address(&"北".repeat(20), "ada@example.com");
        assert!(chinese.ends_with(&format!("issuer={}", "%E5%8C%97".repeat(13))));
    }

    #[test]
    fn only_six_digits_are_the_code_of_an_app() {
        assert_eq!(typed(" 012 345\n"), Some(12_345));
        for other in [
            "",
            "12345",
            "1234567",
            "12345a",
            "+12345",
            "１２３４５６",
            "ABCD-EFGH",
        ] {
            assert_eq!(typed(other), None, "{other}");
        }
    }

    #[test]
    fn a_key_is_random_and_is_not_written_out() {
        let (one, other) = (AppKey::random().unwrap(), AppKey::random().unwrap());
        assert_eq!(one.bytes().len(), 20);
        assert_ne!(one.bytes(), other.bytes());
        assert_eq!(format!("{one:?}"), "AppKey(***)");
    }
}
