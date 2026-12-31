//! Closed pure-Rust validators and the per-scan validator memo.

use crate::pii_impl;

/// A closed, pure-Rust validator. `luhn`, `iban_mod97`, `ipv4` and
/// `us_ssn` reuse `pii_impl`'s checks (one implementation of each
/// checksum in the crate); the rest are local.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Validator {
    Luhn,
    IbanMod97,
    Ipv4,
    UsSsn,
    UsAbaRouting,
    UsNpiLuhn,
    HasDigit,
    GeoCoordinates,
    CalendarDate,
}

impl Validator {
    /// The validator names, in documentation order.
    pub const NAMES: [&'static str; 9] = [
        "luhn",
        "iban_mod97",
        "ipv4",
        "us_ssn",
        "us_aba_routing",
        "us_npi_luhn",
        "has_digit",
        "geo_coordinates",
        "calendar_date",
    ];

    /// The validator one of [`Self::NAMES`] names.
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "luhn" => Self::Luhn,
            "iban_mod97" => Self::IbanMod97,
            "ipv4" => Self::Ipv4,
            "us_ssn" => Self::UsSsn,
            "us_aba_routing" => Self::UsAbaRouting,
            "us_npi_luhn" => Self::UsNpiLuhn,
            "has_digit" => Self::HasDigit,
            "geo_coordinates" => Self::GeoCoordinates,
            "calendar_date" => Self::CalendarDate,
            _ => return None,
        })
    }

    /// Can this validator answer every suffix of `capture` in one linear
    /// pass (so a nested capture family costs one pass, not one per start)?
    /// `has_digit` can (a reverse scan). `geo_coordinates` can only when the
    /// capture carries no comma — the comma is what makes each suffix a
    /// distinct decimal pair — and compile refuses the combination that
    /// would leave a comma-bearing family unbounded (see
    /// `compile_rule`). Every other validator is decided inside a
    /// bounded window, so it needs no pass at all.
    pub(super) fn sweeps(self, capture: &str) -> bool {
        match self {
            Self::HasDigit => true,
            Self::GeoCoordinates => !capture.contains(','),
            _ => false,
        }
    }

    /// Does `candidate` pass?
    pub fn validate(self, candidate: &str) -> bool {
        match self {
            Self::Luhn => pii_impl::luhn(candidate),
            Self::IbanMod97 => pii_impl::iban_mod97(candidate),
            Self::Ipv4 => pii_impl::ipv4(candidate),
            Self::UsSsn => pii_impl::us_ssn(candidate),
            Self::UsAbaRouting => aba_routing(candidate),
            Self::UsNpiLuhn => npi_luhn(candidate),
            Self::HasDigit => candidate.bytes().any(|b| b.is_ascii_digit()),
            Self::GeoCoordinates => geo_coordinates(candidate),
            Self::CalendarDate => calendar_date(candidate),
        }
    }
}

/// The ABA routing-number checksum: nine digits, weighted 3-7-1 repeating.
fn aba_routing(candidate: &str) -> bool {
    // Nine digits exactly: the length gate comes first so a long candidate
    // is refused without a walk (this validator is one of the ones a
    // near-miss flood can point at).
    if candidate.len() != 9 || candidate.bytes().any(|b| !b.is_ascii_digit()) {
        return false;
    }
    const WEIGHTS: [u32; 9] = [3, 7, 1, 3, 7, 1, 3, 7, 1];
    let sum: u32 = candidate
        .bytes()
        .zip(WEIGHTS)
        .map(|(b, w)| u32::from(b - b'0') * w)
        .sum();
    sum.is_multiple_of(10)
}

/// The NPI checksum: ten digits, validated as the Luhn checksum of the
/// health-industry prefix `80840` followed by the identifier.
fn npi_luhn(candidate: &str) -> bool {
    let bytes = candidate.as_bytes();
    if bytes.len() != 10 || bytes.iter().any(|b| !b.is_ascii_digit()) {
        return false;
    }
    let mut prefixed = [0u8; 15];
    prefixed[..5].copy_from_slice(b"80840");
    prefixed[5..].copy_from_slice(bytes);
    let Ok(prefixed) = std::str::from_utf8(&prefixed) else {
        return false;
    };
    pii_impl::luhn(prefixed)
}

/// A decimal number the geo validator accepts: an optional `-`, then
/// digits, then an optional fractional part. Nothing else (no exponent, no
/// `+`, no surrounding space — the validator trims the parts itself).
fn parse_decimal(text: &str) -> Option<f64> {
    let body = text.strip_prefix('-').unwrap_or(text);
    if body.is_empty() {
        return None;
    }
    let mut seen_dot = false;
    for b in body.bytes() {
        match b {
            b'0'..=b'9' => {}
            b'.' if !seen_dot => seen_dot = true,
            _ => return None,
        }
    }
    text.parse::<f64>().ok()
}

/// `lat, lon` with `lat` in `[-90, 90]` and `lon` in `[-180, 180]`.
fn geo_coordinates(candidate: &str) -> bool {
    let Some((lat, lon)) = candidate.split_once(',') else {
        return false;
    };
    let (Some(lat), Some(lon)) = (parse_decimal(lat.trim()), parse_decimal(lon.trim())) else {
        return false;
    };
    (-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon)
}

/// A D/M/Y or M/D/Y date, leap-year aware: `"02/29/2024"` is valid,
/// `"02/29/2023"` is not. Either reading may satisfy the calendar (a
/// value like `13/01/2024` only reads as D/M/Y). Years are Gregorian, so a
/// century year is a leap year exactly when divisible by 400.
fn calendar_date(candidate: &str) -> bool {
    // Three fields of at most four digits and two separators: no valid
    // date is longer than 14 bytes, so refuse a longer candidate before
    // splitting it.
    if candidate.len() > 14 {
        return false;
    }
    let mut nums = [0u32; 3];
    let mut count = 0usize;
    for part in candidate.split(['/', '-']) {
        if count == 3 {
            return false;
        }
        let part = part.trim();
        if part.is_empty() || part.len() > 4 || part.bytes().any(|b| !b.is_ascii_digit()) {
            return false;
        }
        let Ok(value) = part.parse::<u32>() else {
            return false;
        };
        nums[count] = value;
        count += 1;
    }
    if count != 3 {
        return false;
    }
    let [a, b, year] = nums;
    valid_ymd(year, b, a) || valid_ymd(year, a, b)
}

pub(super) fn valid_ymd(year: u32, month: u32, day: u32) -> bool {
    if year == 0 || !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if leap {
                29
            } else {
                28
            }
        }
    };
    day <= days
}

/// Per-scan validator memory. Two shapes make a naive per-candidate
/// validator quadratic on an adversarial input, and one entry answers each:
///
/// - a family of candidates whose captures are **nested with one shared
///   end** (every `sk-` marker in `"sk-"*N` sees the same tail run, so each
///   candidate would re-walk that tail). [`SuffixVerdicts`] answers every
///   suffix of the run from one reverse pass, so the family costs one pass
///   over its longest capture.
/// - a repeated **identical** capture (overlapping trigger phrases that
///   collapse onto the same value), answered by the one-entry `last` memo —
///   for a validator a pass cannot answer (a comma-bearing geo value) that
///   memo is what keeps the shape O(1).
///
/// A validator whose verdict is decided by a bounded window never needs
/// this: it costs a constant per candidate.
///
/// A scan is bound to one lane's bytes and never shared: the two lanes of a
/// folded stage hold different text at the same byte offsets, so a verdict
/// cached in one would be replayed for different bytes in the other.
pub(super) struct ValidatorScan<'a> {
    /// The lane's text. A validator reads the bytes the rule actually
    /// matched, which for the folded lane is the folded text.
    pub(super) text: &'a str,
    suffixes: Option<SuffixVerdicts>,
    /// The last validation of one scan: `(rule, start, end, verdict)`.
    last: Option<(usize, usize, usize, bool)>,
}

struct SuffixVerdicts {
    rule: usize,
    validator: Validator,
    /// The shared capture end; `verdicts[i]` answers
    /// `validator.validate(&text[lo + i..end])`.
    end: usize,
    lo: usize,
    verdicts: Vec<bool>,
}

impl<'a> ValidatorScan<'a> {
    pub(super) fn new(text: &'a str) -> Self {
        Self {
            text,
            suffixes: None,
            last: None,
        }
    }

    /// `validator.validate(capture)`, reusing one reverse pass when the
    /// capture is a suffix of a family already swept.
    pub(super) fn validate(
        &mut self,
        rule: usize,
        validator: Validator,
        start: usize,
        end: usize,
    ) -> bool {
        if let Some((last_rule, last_start, last_end, verdict)) = self.last
            && last_rule == rule
            && last_start == start
            && last_end == end
        {
            // The same capture again (overlapping triggers collapsing onto
            // one value): nothing to recompute, whatever the validator.
            return verdict;
        }
        // A verdict from the family already swept is O(1) and needs no
        // inspection of the capture (asking `sweeps` here would scan every
        // hidden copy of a shared tail, which is the quadratic shape this
        // cache exists to remove).
        if let Some(cached) = &self.suffixes
            && cached.rule == rule
            && cached.validator == validator
            && cached.end == end
            && cached.lo <= start
            && start < end
        {
            return cached.verdicts[start - cached.lo];
        }
        let capture = &self.text[start..end];
        let verdict = if start >= end || !validator.sweeps(capture) {
            // A bounded validator, an empty capture, or a capture a pass
            // cannot answer (a comma-bearing geo value): answer this
            // capture alone. Only a nestable family could make per-capture
            // work quadratic, and compile refuses the unbounded version of
            // that combination.
            validator.validate(capture)
        } else {
            self.sweep(rule, validator, capture, start, end)
        };
        self.last = Some((rule, start, end, verdict));
        verdict
    }

    /// One reverse pass over `capture` answers every suffix of it.
    fn sweep(
        &mut self,
        rule: usize,
        validator: Validator,
        capture: &str,
        start: usize,
        end: usize,
    ) -> bool {
        // A new family (or a start left of the cache): one reverse pass
        // over the whole capture answers every suffix in it. The buffer is
        // reused across families, so a `max_tail`-bounded flood rebuilds
        // into the same allocation instead of one per candidate.
        let mut verdicts = self
            .suffixes
            .take()
            .map(|cached| cached.verdicts)
            .unwrap_or_default();
        verdicts.clear();
        verdicts.resize(end - start, false);
        fill_suffix_verdicts(validator, capture.as_bytes(), &mut verdicts);
        let verdict = verdicts[0];
        self.suffixes = Some(SuffixVerdicts {
            rule,
            validator,
            end,
            lo: start,
            verdicts,
        });
        verdict
    }
}

/// Fill `verdicts[i]` with `validator.validate(&run[i..])` for every
/// suffix of one nested capture family. Only validators for which
/// [`Validator::sweeps`] answered `true` get here.
pub(super) fn fill_suffix_verdicts(validator: Validator, run: &[u8], verdicts: &mut [bool]) {
    // `geo_coordinates` needs a comma between its two parts, and this pass
    // is only asked for a capture that carries none: no suffix of it can be
    // a coordinate pair, so the `false` defaults stand. `has_digit` is the
    // one whose family answer is a reverse scan; a future validator that
    // opts into a sweep adds its own arm here.
    if let Validator::HasDigit = validator {
        let mut seen = false;
        for (slot, byte) in verdicts.iter_mut().zip(run.iter()).rev() {
            seen |= byte.is_ascii_digit();
            *slot = seen;
        }
    }
}
