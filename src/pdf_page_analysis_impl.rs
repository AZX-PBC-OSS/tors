//! Engine-decoupled per-page PDF analysis: word-shape text-quality evidence
//! and the invisible-text OCR policy.
//!
//! [`crate::pdf_impl`] owns every `pdf_oxide` type; this module sees only plain
//! word strings and the raw ratios the engine's signal pass already computed,
//! so each rule is unit-testable without a PDF document and stays reusable from
//! any extraction engine. The public option types defined here are re-exported
//! through [`crate::pdf_impl`], which is their one public path.

/// Word-level ratios the engine's signal pass already computed for the page.
///
/// Carried through untouched: the engine counts these over its own word
/// clustering, which is the same clustering [`TextQualityEvidence::analyze`]
/// reads, so re-deriving them here would only fork the definition.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct UpstreamWordSignals {
    /// Words of two scalars or fewer, over the page's word count.
    pub fragmented_word_ratio: f32,
    /// Adjacent equal word pairs, over the page's word count.
    pub consecutive_repeat_ratio: f32,
}

/// Word-shape evidence for one page: how broken the extracted words look.
///
/// Each field is `None` below its own evidence floor. The three word-shape
/// fields are also `None` for scripts whose word shape says nothing about
/// extraction quality (CJK Han/Kana/Hangul, Thai, Lao, Khmer, Myanmar, Tibetan,
/// and any script outside [`is_supported_script_alpha`]'s six); the repeated-word
/// ratio remains script-agnostic.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct TextQualityEvidence {
    /// The engine's fragmented-word ratio, reported only for pages whose
    /// script has meaningful word boundaries.
    pub fragmented_word_ratio: Option<f32>,
    /// The engine's repeated-word ratio, reported for every script: repeated
    /// tokens are evidence of a scrambled reading order whatever the script.
    pub consecutive_repeat_ratio: Option<f32>,
    /// Mean alphabetic-scalar length of the page's eligible words.
    pub mean_word_length: Option<f32>,
    /// Character-weighted share of the page's eligible alphabetic scalars
    /// sitting in words of [`RUN_TOGETHER_MIN_ALPHA_CHARS`] scalars or more.
    pub run_together_ratio: Option<f32>,
}

impl TextQualityEvidence {
    /// Derive the evidence from one page's engine words.
    ///
    /// `word_texts` is the `text` of each word the engine clustered; a word
    /// can still carry whitespace of its own, so it is re-split exactly as the
    /// engine's own signal pass splits the page (join with one space, then
    /// split on whitespace).
    pub(crate) fn analyze(word_texts: &[&str], upstream: UpstreamWordSignals) -> Self {
        let (engine_words, alpha_total, supported_alpha) = count_engine_alpha(word_texts);
        let shape_applicable = alpha_total > 0
            && supported_alpha as f32 / alpha_total as f32 >= SUPPORTED_SCRIPT_MIN_SHARE;
        let enough_words = engine_words >= MIN_ENGINE_WORDS;
        let (mean_word_length, run_together_ratio) = if shape_applicable {
            eligible_word_shape(word_texts)
        } else {
            (None, None)
        };
        Self {
            fragmented_word_ratio: (enough_words && shape_applicable)
                .then_some(upstream.fragmented_word_ratio),
            consecutive_repeat_ratio: enough_words.then_some(upstream.consecutive_repeat_ratio),
            mean_word_length,
            run_together_ratio,
        }
    }
}

/// How to treat an invisible (`3 Tr`) text layer painted over an image that
/// covers at least half the page.
///
/// Such a layer is an OCR sidecar: the page is a scan with a searchable text
/// painting on it, and the text is the *output* of an earlier OCR pass rather
/// than a native text layer. Which of the two an operator wants is a product
/// decision, so it is opt-in here and [`UseExisting`](Self::UseExisting) keeps
/// the engine's own verdict.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvisibleTextPolicy {
    /// Keep the engine's verdict unchanged; in particular, do not promote a
    /// `TextLayer` page solely because its text is invisible.
    UseExisting,
    /// Treat an upstream `TextLayer` page whose text is at least half invisible
    /// over an image covering at least half the page as the scan it is, so the
    /// caller re-OCRs it instead of trusting the existing sidecar.
    Reocr,
}

/// Per-page classification options that do not change the SemVer-preserving
/// defaults of [`crate::pdf_impl::classify`].
///
/// `#[non_exhaustive]`: build it with [`ClassifyOptions::new`] so a later
/// additive option cannot break callers.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClassifyOptions {
    /// How to treat invisible text layers painted over scan-sized images.
    pub invisible_text_policy: InvisibleTextPolicy,
}

impl ClassifyOptions {
    /// Options with the given invisible-text policy and every other option at
    /// its default.
    pub fn new(invisible_text_policy: InvisibleTextPolicy) -> Self {
        Self {
            invisible_text_policy,
        }
    }
}

/// Whether the opt-in re-OCR policy reclassifies this page as a scan: a
/// `TextLayer` page whose text is at least half invisible (`3 Tr`) beneath an
/// image covering at least half the page is an OCR sidecar over a scan, not a
/// native text layer.
pub(crate) fn invisible_text_masks_scanned_page(
    is_text_layer: bool,
    image_area_ratio: f32,
    invisible_text_ratio: f32,
) -> bool {
    is_text_layer
        && image_area_ratio >= MIN_SCAN_IMAGE_AREA_RATIO
        && invisible_text_ratio >= INVISIBLE_TEXT_SIDECAR_RATIO
}

/// Words a page needs before the engine's per-word ratios describe it.
const MIN_ENGINE_WORDS: usize = 8;

/// Supported-script alphabetic scalars a page needs before its word lengths
/// are reported: below this the mean is noise, not a measurement.
const MIN_ELIGIBLE_ALPHA_CHARS: usize = 24;

/// Share of a page's alphabetic scalars that must belong to a supported script
/// before its word shape is judged at all.
const SUPPORTED_SCRIPT_MIN_SHARE: f32 = 0.90;

/// Alphabetic scalars at which a word is longer than any real single word in
/// the supported scripts: a run-together pair of words.
const RUN_TOGETHER_MIN_ALPHA_CHARS: usize = 20;

/// Minimum image coverage for the Reocr sidecar policy.
const MIN_SCAN_IMAGE_AREA_RATIO: f32 = 0.50;

/// An OCR sidecar's text is at least this far invisible: below it the page
/// still has a real, visible text layer worth extracting.
const INVISIBLE_TEXT_SIDECAR_RATIO: f32 = 0.50;

/// All-ASCII-hex words at least this long are digests and identifiers, not
/// vocabulary.
const HEX_CORE_MIN_LEN: usize = 8;

/// The page's words, re-split exactly as the engine's signal pass sees them,
/// without materializing the joined page string.
fn engine_tokens<'a>(word_texts: &'a [&'a str]) -> impl Iterator<Item = &'a str> + 'a {
    word_texts.iter().flat_map(|text| text.split_whitespace())
}

/// Count the page's words and their alphabetic scalars, split by whether the
/// scalar belongs to a supported script.
fn count_engine_alpha(word_texts: &[&str]) -> (usize, usize, usize) {
    let mut words = 0usize;
    let mut alpha_total = 0usize;
    let mut supported_alpha = 0usize;
    for token in engine_tokens(word_texts) {
        words += 1;
        for ch in token.chars().filter(|ch| ch.is_alphabetic()) {
            alpha_total += 1;
            if is_supported_script_alpha(ch) {
                supported_alpha += 1;
            }
        }
    }
    (words, alpha_total, supported_alpha)
}

/// Mean alphabetic length and character-weighted run-together share over the
/// page's eligible words, or `(None, None)` below the page floor.
fn eligible_word_shape(word_texts: &[&str]) -> (Option<f32>, Option<f32>) {
    let mut tokens = 0usize;
    let mut alpha_chars = 0usize;
    let mut run_together_chars = 0usize;
    for token in engine_tokens(word_texts) {
        let Some(alpha_len) = eligible_token_alpha_len(token) else {
            continue;
        };
        tokens += 1;
        alpha_chars += alpha_len;
        if alpha_len >= RUN_TOGETHER_MIN_ALPHA_CHARS {
            run_together_chars += alpha_len;
        }
    }
    if alpha_chars < MIN_ELIGIBLE_ALPHA_CHARS {
        return (None, None);
    }
    // The floor guarantees at least one eligible token and one alphabetic
    // scalar, so neither division can be by zero.
    (
        Some(alpha_chars as f32 / tokens as f32),
        Some(run_together_chars as f32 / alpha_chars as f32),
    )
}

/// The alphabetic length of a token that is a plain word, or `None` when it is
/// not one: anything carrying digits, or identifier, path, URL, email, or
/// digest punctuation, measures extraction noise rather than vocabulary.
///
/// Edge punctuation and quotes are trimmed first, because a sentence-final
/// period says nothing about the word. Combining diacritical marks are allowed
/// but carry no length, so NFC `café` and NFD `cafe\u{301}` measure the same.
fn eligible_token_alpha_len(token: &str) -> Option<usize> {
    let core = token.trim_matches(is_edge_punctuation);
    if core.is_empty() {
        return None;
    }
    let mut alpha_len = 0usize;
    for ch in core.chars() {
        if is_supported_script_alpha(ch) {
            alpha_len += 1;
        } else if !is_combining_diacritical_mark(ch) {
            return None;
        }
    }
    if alpha_len == 0 || is_ascii_hex_core(core) {
        return None;
    }
    Some(alpha_len)
}

/// Whether a token is an all-ASCII-hex digest or identifier rather than a
/// word. Pure-letter hex (`deadbeef`) survives the alphabetic filter, so it
/// needs its own rule.
fn is_ascii_hex_core(core: &str) -> bool {
    core.len() >= HEX_CORE_MIN_LEN && core.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Whether `ch` is an alphabetic scalar of one of the six scripts whose word
/// shape carries extraction-quality signal: Latin, Cyrillic, Greek, Arabic,
/// Hebrew, and Devanagari.
///
/// A zero-dependency range union rather than a Unicode script table: these are
/// the blocks real born-digital documents in those scripts use, and every
/// scalar outside them (CJK, Thai, Lao, Khmer, Myanmar, Tibetan, unknown)
/// counts against the page's supported share, which is what makes the
/// evidence `None` there.
fn is_supported_script_alpha(ch: char) -> bool {
    if !ch.is_alphabetic() {
        return false;
    }
    matches!(
        u32::from(ch),
        // Latin, including IPA/phonetic letters, ligatures, and fullwidth forms.
        0x0041..=0x005A
            | 0x0061..=0x007A
            | 0x00C0..=0x00D6
            | 0x00D8..=0x00F6
            | 0x00F8..=0x00FF
            | 0x0100..=0x017F
            | 0x0180..=0x024F
            | 0x0250..=0x02AF
            | 0x02B0..=0x02FF
            | 0x1D00..=0x1DBF
            | 0x1DF00..=0x1DFFF
            | 0x1E00..=0x1EFF
            | 0x2C60..=0x2C7F
            | 0xA720..=0xA7FF
            | 0xAB30..=0xAB6F
            | 0xFB00..=0xFB06
            | 0x10780..=0x107BF
            | 0xFF21..=0xFF3A
            | 0xFF41..=0xFF5A
            // Greek and Greek Extended.
            | 0x0370..=0x03FF
            | 0x1F00..=0x1FFF
            // Cyrillic, its supplements, and its extended blocks.
            | 0x0400..=0x04FF
            | 0x0500..=0x052F
            | 0x1C80..=0x1C8F
            | 0x1E030..=0x1E08F
            | 0x2DE0..=0x2DFF
            | 0xA640..=0xA69F
            // Hebrew, including presentation forms.
            | 0x0590..=0x05FF
            | 0xFB1D..=0xFB4F
            // Arabic, its supplements, extended blocks, and presentation forms.
            | 0x0600..=0x06FF
            | 0x0750..=0x077F
            | 0x0870..=0x08FF
            | 0x10EC0..=0x10EFF
            | 0xFB50..=0xFDFF
            | 0xFE70..=0xFEFF
            // Devanagari and its extended blocks.
            | 0x0900..=0x097F
            | 0xA8E0..=0xA8FF
            | 0x11B00..=0x11B5F
    )
}

/// Whether `ch` is a combining diacritical mark, which joins the preceding
/// letter rather than standing on its own.
fn is_combining_diacritical_mark(ch: char) -> bool {
    matches!(u32::from(ch), 0x0300..=0x036F)
}

/// Whether `ch` is punctuation that can sit at a word's edge without changing
/// the word: sentence punctuation, quotes (ASCII, curly, and guillemets), and
/// brackets.
fn is_edge_punctuation(ch: char) -> bool {
    matches!(
        ch,
        '.' | ','
            | ';'
            | ':'
            | '!'
            | '?'
            | '"'
            | '\''
            | '('
            | ')'
            | '['
            | ']'
            | '{'
            | '}'
            | '<'
            | '>'
            | '\u{2018}' // ‘
            | '\u{2019}' // ’
            | '\u{201A}' // ‚
            | '\u{201B}' // ‛
            | '\u{201C}' // “
            | '\u{201D}' // ”
            | '\u{201E}' // „
            | '\u{201F}' // ‟
            | '\u{00AB}' // «
            | '\u{00BB}' // »
            | '\u{2039}' // ‹
            | '\u{203A}' // ›
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The ratios a caller would carry in from the engine's signal pass.
    const UPSTREAM: UpstreamWordSignals = UpstreamWordSignals {
        fragmented_word_ratio: 0.25,
        consecutive_repeat_ratio: 0.125,
    };

    fn analyze_page(word_texts: &[&str]) -> TextQualityEvidence {
        TextQualityEvidence::analyze(word_texts, UPSTREAM)
    }

    /// Eight plain Latin words: the page shape every floor below is measured
    /// against.
    const PLAIN_WORDS: [&str; 8] = [
        "quarterly",
        "engineering",
        "report",
        "classification",
        "documentation",
        "review",
        "analysis",
        "summary",
    ];

    #[test]
    fn a_plain_born_digital_page_reports_every_evidence_field() {
        let evidence = analyze_page(&PLAIN_WORDS);
        assert_eq!(evidence.fragmented_word_ratio, Some(0.25));
        assert_eq!(evidence.consecutive_repeat_ratio, Some(0.125));
        // 9 + 11 + 6 + 14 + 13 + 6 + 8 + 7 = 74 alphabetic scalars over 8 words.
        assert_eq!(evidence.mean_word_length, Some(74.0 / 8.0));
        // No word reaches the run-together length.
        assert_eq!(evidence.run_together_ratio, Some(0.0));
    }

    #[test]
    fn engine_word_strings_are_resplit_on_embedded_whitespace() {
        let joined = [
            "quarterly engineering",
            "report classification",
            "documentation review",
            "analysis summary",
        ];
        assert_eq!(analyze_page(&joined), analyze_page(&PLAIN_WORDS));
    }

    #[test]
    fn the_engine_word_floor_gates_only_the_passed_through_ratios() {
        let seven_words = &PLAIN_WORDS[..7];
        let evidence = analyze_page(seven_words);
        assert_eq!(evidence.fragmented_word_ratio, None);
        assert_eq!(evidence.consecutive_repeat_ratio, None);
        // Word-shape evidence has its own floor and is unaffected.
        assert!(evidence.mean_word_length.is_some());
        assert!(evidence.run_together_ratio.is_some());
    }

    #[test]
    fn every_supported_script_reports_word_shape_evidence() {
        // The same eight-word page in each of the six scripts whose word shape
        // carries signal.
        let pages: [(&str, &str); 6] = [
            ("latin", "documentation"),
            ("cyrillic", "документация"),
            ("greek", "τεκμηρίωση"),
            ("arabic", "التوثيق"),
            ("hebrew", "תיעוד"),
            ("devanagari", "अभिलेखागार"),
        ];
        for (script, word) in pages {
            let page = [word; 8];
            let evidence = analyze_page(&page);
            assert!(
                evidence.mean_word_length.is_some(),
                "{script}: mean word length must be reported"
            );
            assert!(
                evidence.run_together_ratio.is_some(),
                "{script}: run-together ratio must be reported"
            );
            assert!(
                evidence.fragmented_word_ratio.is_some(),
                "{script}: fragmented-word ratio must be reported"
            );
        }
    }

    #[test]
    fn supported_scripts_include_extended_and_presentation_form_alphabets() {
        // Real documents do not confine these scripts to their base Unicode
        // blocks: dictionaries use IPA, PDF Arabic is often extracted in
        // presentation forms, and fullwidth Latin occurs in CJK documents.
        let pages: [(&str, &str); 6] = [
            ("latin ipa", "ɐɐɐɐ"),
            ("cyrillic extended-b", "ꙀꙀꙀꙀ"),
            (
                "arabic presentation forms-a",
                "\u{FE8E}\u{FEB3}\u{FE98}\u{FEDF}",
            ),
            (
                "arabic presentation forms-b",
                "\u{FE8D}\u{FE91}\u{FE97}\u{FE9F}",
            ),
            (
                "hebrew presentation forms",
                "\u{FB1D}\u{FB1F}\u{FB2A}\u{FB2B}",
            ),
            ("fullwidth latin", "ＡＢＣＤ"),
        ];
        for (script, word) in pages {
            let page = [word; 8];
            let evidence = analyze_page(&page);
            assert!(
                evidence.mean_word_length.is_some(),
                "{script}: supported-script word shape must be reported"
            );
            assert!(
                evidence.fragmented_word_ratio.is_some(),
                "{script}: supported-script fragmentation must be reported"
            );
        }
    }

    #[test]
    fn non_word_script_pages_report_only_the_script_agnostic_ratio() {
        // CJK, Thai, Lao, Khmer, Myanmar, and Tibetan have no space-delimited
        // words, so word shape says nothing about their extraction quality;
        // repeated tokens still do.
        let pages: [(&str, &str); 8] = [
            ("han", "文档分析"),
            ("hiragana", "ぶんしょ"),
            ("hangul", "문서분석"),
            ("thai", "เอกสาร"),
            ("lao", "ເອກະສານ"),
            ("khmer", "ឯកសារ"),
            ("myanmar", "စာရွက်"),
            ("tibetan", "ཡིག་ཆ"),
        ];
        for (script, word) in pages {
            let page = [word; 8];
            let evidence = analyze_page(&page);
            assert_eq!(
                evidence.mean_word_length, None,
                "{script}: word shape is not measured"
            );
            assert_eq!(
                evidence.run_together_ratio, None,
                "{script}: run-together is not measured"
            );
            assert_eq!(
                evidence.fragmented_word_ratio, None,
                "{script}: fragmentation is not measured"
            );
            assert_eq!(
                evidence.consecutive_repeat_ratio,
                Some(0.125),
                "{script}: repeated tokens stay script-agnostic evidence"
            );
        }
    }

    #[test]
    fn the_supported_script_share_boundary_is_ninety_percent() {
        // Nine 9-scalar Latin words (81 supported scalars) against nine or ten
        // single Han words: 81/90 == 0.90 is the floor, 81/91 is below it.
        let mut at_floor: Vec<&str> = vec!["quarterly"; 9];
        at_floor.extend(["文"; 9]);
        let evidence = analyze_page(&at_floor);
        assert_eq!(
            evidence.mean_word_length,
            Some(81.0 / 9.0),
            "81/90 is exactly the 90% floor"
        );

        let mut below_floor: Vec<&str> = vec!["quarterly"; 9];
        below_floor.extend(["文"; 10]);
        let evidence = analyze_page(&below_floor);
        assert_eq!(evidence.mean_word_length, None);
        assert_eq!(evidence.run_together_ratio, None);
        assert_eq!(evidence.fragmented_word_ratio, None);
        assert_eq!(evidence.consecutive_repeat_ratio, Some(0.125));
    }

    #[test]
    fn nfd_and_nfc_diacritics_measure_the_same_word_length() {
        // The same four-scalar word in both normal forms: the combining acute
        // accent joins the `e` and carries no length of its own.
        let nfc = ["café", "documentation", "engineering", "classification"];
        let nfd = [
            "cafe\u{301}",
            "documentation",
            "engineering",
            "classification",
        ];
        let nfc_evidence = analyze_page(&nfc);
        let nfd_evidence = analyze_page(&nfd);
        assert_eq!(nfc_evidence.mean_word_length, nfd_evidence.mean_word_length);
        assert_eq!(
            nfc_evidence.run_together_ratio,
            nfd_evidence.run_together_ratio
        );
        assert!(nfc_evidence.mean_word_length.is_some());
    }

    #[test]
    fn edge_punctuation_and_quotes_do_not_change_the_measurement() {
        let plain = analyze_page(&[
            "documentation",
            "quarterly",
            "engineering",
            "report",
            "classification",
            "internationally",
        ]);
        let punctuated = analyze_page(&[
            "(documentation)",
            "\"quarterly\"",
            "«engineering»,",
            "report.",
            "classification;",
            "\u{2018}internationally\u{2019}!",
        ]);
        assert_eq!(punctuated.mean_word_length, plain.mean_word_length);
        assert_eq!(punctuated.run_together_ratio, plain.run_together_ratio);
        assert_eq!(
            plain.mean_word_length,
            Some(68.0 / 6.0),
            "punctuation carries no length"
        );
    }

    #[test]
    fn identifiers_digits_and_hex_digests_are_not_eligible_words() {
        // Every rejected token would carry the page from 20 to at least 24
        // alphabetic scalars if it were counted, so `None` proves the token is
        // excluded rather than merely too short.
        const BASE: &str = "internationalization"; // 20 scalars
        let rejected = [
            ("digits inside", "abcdefghij1234567890"),
            ("snake identifier", "user_identifier_name"),
            ("path", "https://example.com/documentation"),
            ("email", "someone@example.com"),
            ("kebab identifier", "kebab-case-identifier"),
            ("apostrophe", "don't"),
            ("ascii hex digest", "deadbeefcafe"),
        ];
        for (label, token) in rejected {
            let evidence = analyze_page(&[BASE, token]);
            assert_eq!(
                evidence.mean_word_length, None,
                "{label}: {token} must not count as a word"
            );
            assert_eq!(
                evidence.run_together_ratio, None,
                "{label}: {token} must not count toward run-together length"
            );
        }

        // The hex cutoff is inclusive: seven letters are vocabulary-shaped,
        // eight are the digest/identifier shape the rule excludes.
        let at_hex_floor = analyze_page(&[BASE, "deadbeef"]);
        assert_eq!(at_hex_floor.mean_word_length, None);
        let below_hex_floor = analyze_page(&[BASE, "deadbee"]);
        assert_eq!(below_hex_floor.mean_word_length, Some(27.0 / 2.0));

        // The same base plus a plain word clears the floor.
        let control = analyze_page(&[BASE, "documentation"]);
        assert_eq!(control.mean_word_length, Some(33.0 / 2.0));
    }

    #[test]
    fn the_eligible_alpha_floor_gates_the_length_metrics() {
        // 13 + 9 + 1 = 23 alphabetic scalars: immediately below the floor.
        let short_page = analyze_page(&["documentation", "quarterly", "a"]);
        assert_eq!(short_page.mean_word_length, None);
        assert_eq!(short_page.run_together_ratio, None);

        // Replacing the one-scalar word with two scalars reaches exactly 24.
        let at_floor = analyze_page(&["documentation", "quarterly", "ab"]);
        assert_eq!(at_floor.mean_word_length, Some(24.0 / 3.0));
        assert_eq!(at_floor.run_together_ratio, Some(0.0));
    }

    #[test]
    fn run_together_ratio_is_character_weighted_not_token_weighted() {
        // Two 20-plus-scalar compounds among six short words: a token-weighted
        // ratio would read 2/8, the character-weighted one 73/94.
        let page = [
            "Rechtsschutzversicherungsgesellschaften", // 39
            "Donaudampfschifffahrtsgesellschaft",      // 34
            "the",
            "and",
            "for",
            "with",
            "from",
            "this",
        ];
        let evidence = analyze_page(&page);
        assert_eq!(evidence.mean_word_length, Some(94.0 / 8.0));
        let ratio = evidence.run_together_ratio.expect("page clears the floor");
        assert!(
            (ratio - 73.0 / 94.0).abs() < 1e-6,
            "expected 73/94 character-weighted, got {ratio}"
        );
        assert!(
            (ratio - 2.0 / 8.0).abs() > 0.4,
            "a token-weighted ratio must not satisfy the character-weighted one"
        );
    }

    #[test]
    fn run_together_threshold_is_twenty_alphabetic_scalars() {
        let evidence = analyze_page(&["uuuuuuuuuuuuuuuuuuu", "zzzzzzzzzzzzzzzzzzzz"]);
        assert_eq!(evidence.mean_word_length, Some(39.0 / 2.0));
        assert_eq!(evidence.run_together_ratio, Some(20.0 / 39.0));
    }

    #[test]
    fn reocr_needs_sufficient_image_coverage_beneath_an_invisible_text_layer() {
        assert!(invisible_text_masks_scanned_page(true, 0.50, 0.50));
        assert!(invisible_text_masks_scanned_page(true, 0.72, 1.0));
        // Below either threshold the page is a real text layer over an image.
        assert!(!invisible_text_masks_scanned_page(true, 0.49, 0.99));
        assert!(!invisible_text_masks_scanned_page(true, 0.99, 0.49));
        // A page the engine already reads as a scan needs no promotion.
        assert!(!invisible_text_masks_scanned_page(false, 0.99, 1.0));
    }
}
