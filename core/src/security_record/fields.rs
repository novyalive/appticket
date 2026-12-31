//! The names of the fields that the entries of customers, requesters, sites, assets and services have in place
//! of what those fields say.

use serde_json::{Value, json};

/// Each name that an entry may have. The page has words for them, by `fields` in
/// web/src/recordedChangeWords.ts, as a test here checks.
const FIELDS: &[&str] = &[
    "name",
    "legal_name",
    "tax_id",
    "tax_country",
    "address",
    "phone",
    "website",
    "notes",
    "sla",
    "deadlines_to_respect_percent",
    "at_risk_below_percent",
    "domains",
    "phone_numbers",
    "job_title",
    "site",
    "contact_address",
    "serial_number",
    "kind",
    "holder",
    "description",
];

/// The names of those that differ, of fields with whether each is as it was: as an entry gives them, and
/// the report of an import.
pub(crate) fn differing<const N: usize>(fields: [(&'static str, bool); N]) -> Vec<&'static str> {
    let differ = fields.into_iter().filter(|(_, same)| !same);
    differ.map(|(name, _)| name).collect()
}

/// What an entry has of the fields called `names`.
pub(super) fn value(names: &[&str]) -> Value {
    debug_assert!(
        names.iter().all(|name| FIELDS.contains(name)),
        "one of {names:?} is not among the names that the page has words for"
    );
    json!({"fields": names})
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The page lists the names that the core gives, and has a word for each in every language.
    #[test]
    fn the_page_has_words_for_each_field_in_every_language() {
        let page = include_str!("../../../web/src/recordedChangeWords.ts");
        let listed = page.split_once("const fields = [").unwrap().1;
        let listed = listed.split_once(']').unwrap().0;
        let listed: Vec<&str> = listed.split('\'').skip(1).step_by(2).collect();
        assert_eq!(listed, FIELDS);
        for language in crate::proposals::UI_LANGUAGES {
            let catalogs = concat!(env!("CARGO_MANIFEST_DIR"), "/../web/src/i18n/locales");
            let catalog = std::fs::read(format!("{catalogs}/{language}.json")).unwrap();
            let catalog: Value = serde_json::from_slice(&catalog).unwrap();
            for name in FIELDS {
                let key = format!("securityRecord.changed.field.{name}");
                let word = catalog[&key].as_str().unwrap_or_default();
                assert!(!word.is_empty(), "{language}.json has no {key}");
            }
        }
    }
}
