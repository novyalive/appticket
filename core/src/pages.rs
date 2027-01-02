//! Lists read in pages: the most recent first, and the inbox the oldest first.

use time::OffsetDateTime;
use uuid::Uuid;

/// Where a page ends: the time and the id of its last entry, the id telling apart those of the same
/// time, so that the pages neither repeat nor skip any while new ones are recorded. Written as the
/// time in microseconds since 1970, the database's precision, and the id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageEnd {
    pub at: OffsetDateTime,
    pub id: Uuid,
}

impl PageEnd {
    /// The place before every entry, for a list read the oldest first: none is of before 1970.
    pub const BEFORE_ALL: PageEnd = PageEnd {
        at: OffsetDateTime::UNIX_EPOCH,
        id: Uuid::nil(),
    };
}

impl std::fmt::Display for PageEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let micros = self.at.unix_timestamp_nanos() / 1000;
        write!(f, "{micros}_{}", self.id)
    }
}

impl std::str::FromStr for PageEnd {
    type Err = ();

    fn from_str(written: &str) -> std::result::Result<PageEnd, ()> {
        let (micros, id) = written.split_once('_').ok_or(())?;
        // Never before 1970, which nothing was recorded before, and which keeps the time within
        // what the database stores: one thousands of years back would fail there.
        let nanos = micros
            .parse::<i128>()
            .ok()
            .filter(|micros| *micros >= 0)
            .and_then(|micros| micros.checked_mul(1000))
            .ok_or(())?;
        Ok(PageEnd {
            at: OffsetDateTime::from_unix_timestamp_nanos(nanos).map_err(|_| ())?,
            id: id.parse().map_err(|_| ())?,
        })
    }
}

/// The page of `size` entries out of `read`, which holds one more when there are others after them,
/// and what reads those: the end of the page, by `end`.
pub fn page<T>(
    mut read: Vec<T>,
    size: usize,
    end: impl Fn(&T) -> PageEnd,
) -> (Vec<T>, Option<String>) {
    let next = if read.len() > size {
        read.truncate(size);
        read.last().map(|last| end(last).to_string())
    } else {
        None
    };
    (read, next)
}
