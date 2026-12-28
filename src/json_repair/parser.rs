//! The repair parser core: a port of json_repair's `json_parser.py`
//! (upstream: <https://github.com/mangiucugna/json_repair>, MIT, commit
//! 251d141786d0f6ff561f6ec04d90188a338e2470). This file holds the shared
//! `Parser` state and the utility methods every sibling file drives
//! (the `get`/`skip`/`scroll`/`skip_to_character` trio, the context stack,
//! the whitespace scans); the parse methods themselves are split across the
//! sibling files exactly like upstream split its modules:
//!
//! - here (agent A2's section, below the utilities): `parse_json`
//!   (the dispatch loop + schema fast-path suffix probe), `parse`
//!   /`parse_with_schema` (the top-level orchestration incl. the salvage
//!   fragment loop), `parse_number` (parse_number.py), `parse_comment`
//!   (parse_comment.py).
//! - `string.rs` (agent A3): `parse_string` + every parse_string.py helper.
//! - `object.rs` (agent A4): `parse_object` (parse_object.py).
//! - `array.rs` (agent A4): `parse_array` (parse_array.py).
//! - `parenthesized.rs` (agent A4): the tuple/grouping classifiers and
//!   `parse_parenthesized` (parser_parenthesized.py).
//!
//! # The pinned cross-file surface
//!
//! `impl Parser` blocks are split across this crate's files (legal in one
//! crate); these are the signatures every cross-file call uses: port
//! against them exactly:
//!
//! ```rust,ignore
//! // parser.rs (A2):
//! impl Parser {
//!     fn parse_json(&mut self, schema: Option<&Value>, path: &str,
//!                   finalize_schema: bool, record_top_level_value: bool)
//!         -> Result<Value, String>;          // json_parser.py parse_json
//!     fn parse(&mut self) -> Result<Value, String>;             // .parse()
//!     fn parse_with_schema(&mut self) -> Result<Value, String>; // .parse_with_schema()
//!     fn parse_number(&mut self) -> Result<Value, String>;      // parse_number.py
//!     fn parse_comment(&mut self, record_top_level_value: bool) -> Result<Value, String>;
//!     fn take_repairer(&mut self) -> Option<SchemaRepairer>;    // back to repair() for the final validate
//! }
//! // string.rs (A3):
//! impl Parser {
//!     fn parse_string(&mut self) -> Result<Value, String>;
//!     fn parse_json_llm_block(&mut self) -> Result<Option<Value>, String>; // Python's `False` -> Ok(None)
//! }
//! // object.rs (A4):
//! impl Parser { fn parse_object(&mut self, schema: Option<&Value>, path: &str) -> Result<Value, String>; }
//! // array.rs (A4):
//! impl Parser { fn parse_array(&mut self, schema: Option<&Value>, path: &str,
//!                              closing_delimiter: char) -> Result<Value, String>; }
//! // parenthesized.rs (A4):
//! impl Parser {
//!     fn parenthesized_is_explicit_tuple(&self) -> bool;
//!     fn top_level_parenthesized_can_start_value(&self) -> bool;
//!     fn parse_parenthesized(&mut self, schema: Option<&Value>, path: &str) -> Result<Value, String>;
//! }
//! ```
//!
//! Python `with self.context.enter(X):` blocks port to explicit
//! `self.ctx_push(X)` / `self.ctx_pop()` pairs bracketing the same region
//! (including on the early-return paths: the Python context manager pops
//! on every exit, so every `?`/early return inside such a region needs its
//! pop; the simplest faithful shape is a closure or a guard run to the
//! region's end, A3/A4's call).
//!
//! `self.log(...)` sites in the Python sources become rationale comments
//! here (upstream's log texts are not ported; the diagnostics surface is
//! schema-layer actions in v1: see mod.rs's scope note).

use super::char_buffer::CharBuffer;
use super::{
    DEADLINE_FORCE_SCAN_CHARS, DeadlineMeter, MAX_NESTING, STRING_DELIMITERS, Value,
    is_number_run_char,
};
use crate::json_schema_impl::{ResolvedSchema, SchemaRepairer, TRUE_SCHEMA, resolve_schema_at};
use crate::normalize_impl::is_py_whitespace;

/// json_context.py's `ContextValues`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ctx {
    ObjectKey,
    ObjectValue,
    Array,
}

/// json_parser.py's `_resolve_schema_for_parse`: decide whether this
/// `parse_json` call is schema-guided, and with which schema. The
/// repairer engages only when real guidance was passed (None and a
/// `true` schema mean "no constraints"); `$ref` chains resolve here so
/// the container parsers see the target schema. Returns
/// (repairer-active, schema-to-use). The result borrows either the
/// caller's root reference or the passed schema, never the repairer.
fn resolve_schema_for_parse<'a>(
    root: &'a Value,
    schema: Option<&'a Value>,
) -> Result<(bool, Option<&'a Value>), String> {
    let Some(schema_value) = schema else {
        return Ok((false, None));
    };
    if matches!(schema_value, Value::Bool(true)) {
        return Ok((false, Some(schema_value)));
    }
    match resolve_schema_at(root, schema_value)? {
        // Resolved to `true`: no guidance. Upstream keeps the resolved
        // schema and drops the repairer; the schema value is dead weight
        // from here on either way. A `false` resolution has no
        // ResolvedSchema variant: the repairer maps it to the "Schema does
        // not allow any values." Err carried by `?` above, which is
        // exactly upstream's raise for it.
        ResolvedSchema::True => Ok((false, Some(&TRUE_SCHEMA))),
        ResolvedSchema::Schema(resolved) => Ok((true, Some(resolved))),
    }
}

/// json_parser.py's `JSONParser`: the mutable repair machine. The input is
/// a [`CharBuffer`] of codepoints (Python str indexing is codepoint
/// indexing; exact parity, astral chars included) that stays mutable: the
/// duplicate-key split and the escaped-object reparse splice new text into
/// it and rewind `index`. Those edits go through [`Parser::insert_char`] /
/// [`Parser::splice_range`], which charge the gap movement to the deadline
/// meter and drop every buffer-keyed memo, so an edit costs its own
/// distance rather than the buffer length.
pub(crate) struct Parser<'a> {
    /// The input as codepoints; spliced by the object-repair heuristics.
    pub(crate) s: CharBuffer,
    /// The untouched UTF-8 source `s` was built from, while it still matches:
    /// the missing-opening-object-brace probe validates and decodes it
    /// directly, so a candidate object never needs a `"{" + s` copy.
    /// Cleared by every buffer-mutating splice (see `object.rs`), which makes
    /// the `raw == s` invariant structural rather than argued.
    pub(crate) raw: Option<&'a str>,
    /// The cursor, in codepoint units (Python's `self.index`).
    pub(crate) index: usize,
    /// json_context.py's context stack: `context.current` is the last entry
    /// (`ctx_current`), `ContextValues.X in self.context.context` is
    /// "anywhere in the stack" (`ctx_has`).
    pub(crate) context: Vec<Ctx>,
    /// json_parser.py's `deferred_contexts`: contexts re-entered on the next
    /// `parse_json` call after an object/array reparse rewound the cursor.
    pub(crate) deferred_contexts: Vec<Ctx>,
    /// Strict mode: repair heuristics raise instead (the §8 catalog).
    pub(crate) strict: bool,
    /// json_fd is None for every tors input, so upstream's
    /// `try_valid_json_suffix` is always true here: after the parser has
    /// skipped garbage to a `{`/`[`, one `raw_decode` probe may claim the
    /// rest as valid JSON (once per Parser).
    pub(crate) try_valid_json_suffix: bool,
    pub(crate) has_tried_valid_json_suffix: bool,
    /// The salvage loop's "did this parse_json call actually find a value"
    /// flag (record_top_level_value machinery).
    pub(crate) last_parse_found_value: bool,
    /// The schema layer, attached for schema-guided parsing (None for plain
    /// repairs). Returned to `repair()` afterwards via `take_repairer`.
    pub(crate) schema_repairer: Option<SchemaRepairer>,
    /// Container-nesting depth for the MAX_NESTING guard: parse_json's `{`,
    /// `[`, and `(` branches increment on entry and decrement on their way
    /// out, as do the continuation recursions (complete_object_parse's
    /// comma-merge and merge_object_array_continuation's array-merge),
    /// empty-object retries (repair_empty_object_result in object.rs), and
    /// nested LLM-fence blocks (parse_json_llm_block in string.rs), so every
    /// recursive descent shares one MAX_NESTING budget. Exceeding the cap
    /// raises the recursion-depth ValueError (upstream hits Python's
    /// RecursionError at a comparable depth; tors normalizes it: see
    /// mod.rs's docs).
    pub(crate) depth: usize,
    /// parse_comment's parse_json re-entry depth. Garbage-separated
    /// comment runs (`'/x' * n`) chain parse_json → parse_comment →
    /// parse_json without unwinding: 2 stack frames per 2 input chars in
    /// tors (upstream's RecursionError fires at ~500 pairs and is
    /// normalized to the same ValueError); the cap keeps the chain from
    /// overflowing the native stack. Consecutive comment runs are absorbed
    /// by parse_comment's own loop and cost one re-entry, so legitimate
    /// inputs never approach the cap.
    comment_depth: usize,
    /// The deadline clock, armed by `repair()`: it starts at the top of
    /// that call, so the budget covers the fence pre-pass and the strict
    /// fast path, not just this parser. An unarmed meter is unbounded
    /// (every caller that passes no `deadline_ms`).
    deadline: DeadlineMeter,
    /// The lookahead memo for skip_to_character, keyed by target set and
    /// lived at the parser level (a deliberate divergence from upstream,
    /// which scopes it to one string's parse state): entries are pure
    /// buffer facts: (targets, start) -> first unescaped match, valid for
    /// every anchored reader, so sharing them across the many short
    /// string parses of one repair (e.g. `'{' + 'a:b,'*n + '}'` parses n
    /// values, each with a fresh state and, upstream, a fresh O(n)-to-end
    /// scan per comma) is exact. Bounded per key (see string.rs's
    /// `cache_put`). Both buffer-mutating sites
    /// (split_object_on_duplicate_key's `{` insert and
    /// repair_empty_object_result's normalization splice) clear it through
    /// [`Self::invalidate_buffer_caches`].
    pub(crate) lookahead_cache: Vec<(LookaheadKey, LookaheadEntry)>,
    /// The closing-quote memo behind `string.rs`'s
    /// `brace_before_code_fence_belongs_to_string`: one slot per
    /// [`STRING_DELIMITERS`] char, in that order, holding the first
    /// *closing-context* outer quote at/after an absolute start (or `None`
    /// when none remains). Same covering rule as `lookahead_cache`, but a
    /// separate, allocation-free cache: the raw-quote memo cannot answer
    /// the two-step closing predicate and its 8-entry cap lets repeated
    /// fences replay a long run of non-closing quotes. Cleared by
    /// [`Self::invalidate_buffer_caches`].
    pub(crate) fence_closing_quote_cache: [FenceQuoteEntry; STRING_DELIMITERS.len()],
    /// Test-only running total of [`Self::note_scan_distance`] charges, so a
    /// unit test can prove a scan reports the distance it traverses (an
    /// expired deadline then aborts at the next check). Production builds
    /// compile neither the field nor the accessor.
    #[cfg(test)]
    scan_distance: std::cell::Cell<usize>,
    /// Scratch for string.rs's array_pairing_walk (one walk's outer-target
    /// positions and per-interval stop chars): owned by the parser, taken
    /// for the walk and returned with capacity kept, so repeated walks
    /// neither re-allocate nor pay logarithmic Vec growth. Memory is
    /// bounded by the largest walk in the repair.
    pub(crate) pairing_scratch_outers: Vec<usize>,
    pub(crate) pairing_scratch_stops: Vec<Option<usize>>,
}

/// The lookahead-cache key: the target chars in call order, '\0'-padded
/// (upstream's dict keys are the target tuples; no target is ever '\0',
/// and the largest set upstream builds is the 6-element
/// `[*STRING_DELIMITERS, "{", "["]`).
pub(crate) type LookaheadKey = [char; 6];
/// One memo entry: `(scan start, first unescaped match)`, `None` = "no
/// unescaped target at or after start".
pub(crate) type LookaheadEntry = (usize, Option<usize>);
/// One `fence_closing_quote_cache` slot: `(scan start, first
/// closing-context quote at/after it)` in absolute codepoint positions.
pub(crate) type FenceQuoteEntry = Option<(usize, Option<usize>)>;

impl<'a> Parser<'a> {
    pub(crate) fn new(
        s: &'a str,
        strict: bool,
        schema_repairer: Option<SchemaRepairer>,
    ) -> Parser<'a> {
        // The char buffer is built once, at its exact size (see
        // `CharBuffer::from_str`); the edit heuristics pay their own
        // movement rather than needing spare headroom here.
        Parser {
            s: CharBuffer::from_str(s),
            raw: Some(s),
            index: 0,
            context: Vec::new(),
            deferred_contexts: Vec::new(),
            strict,
            try_valid_json_suffix: true,
            has_tried_valid_json_suffix: false,
            last_parse_found_value: false,
            schema_repairer,
            depth: 0,
            comment_depth: 0,
            deadline: DeadlineMeter::default(),
            lookahead_cache: Vec::new(),
            fence_closing_quote_cache: [None; STRING_DELIMITERS.len()],
            #[cfg(test)]
            scan_distance: std::cell::Cell::new(0),
            pairing_scratch_outers: Vec::new(),
            pairing_scratch_stops: Vec::new(),
        }
    }

    /// json_parser.py's `get_char_at`: with Python indexing semantics: the
    /// position is `index + count` in codepoints; a negative position wraps
    /// from the end (`json_str[-1]` is the last character); out of range
    /// (either side) is `None` (upstream's IndexError -> None).
    pub(crate) fn get(&self, count: isize) -> Option<char> {
        let pos = self.index as isize + count;
        if pos >= 0 {
            self.s.get(pos as usize).copied()
        } else {
            let len = self.s.len() as isize;
            if pos >= -len {
                self.s.get((len + pos) as usize).copied()
            } else {
                None
            }
        }
    }

    /// The character at the cursor (the overwhelmingly common `get(0)`).
    pub(crate) fn cur(&self) -> Option<char> {
        self.get(0)
    }

    /// Whether a deadline is armed. The scan loops split on this so the
    /// unbounded path compiles deadline-free (see `scan_string_body`).
    #[inline]
    pub(crate) fn deadline_armed(&self) -> bool {
        self.deadline.is_armed()
    }

    /// Arm the deadline with `repair()`'s clock (started at the top of
    /// that call): the parser only reads it. The forced check makes an
    /// already-expired budget abort on iteration 1 of `parse_json` instead
    /// of waiting for the 256th sampled check, however much work
    /// `Parser::new` (the full codepoint-buffer copy) already did.
    pub(crate) fn set_deadline(&mut self, started: std::time::Instant, ms: f64) {
        self.deadline.set(started, ms);
        self.deadline.force_check();
    }

    /// The sampled check for O(1)-iteration loops: `scan_string_body`'s
    /// char scan and (through [`Self::check_deadline`]) the `parse_json`
    /// dispatch loop. See [`DeadlineMeter::expired`] for the 1-in-256
    /// sampling policy and [`Self::force_deadline_check`] for the tightness
    /// remedy wherever a single iteration can cost O(n).
    #[inline]
    pub(crate) fn deadline_expired(&self) -> bool {
        self.deadline.expired()
    }

    /// Force the next check to read the clock. Call after any work whose
    /// cost is proportional to the remaining input: a buffer splice, a
    /// long scan, a long span build.
    #[inline]
    pub(crate) fn force_deadline_check(&self) {
        self.deadline.force_check();
    }

    /// The dispatch-loop check: sampled through [`Self::deadline_expired`],
    /// `Err` carrying the sticky payload once the budget is exceeded, and
    /// on every later call, so an abort can never be swallowed by a retry
    /// layer.
    #[inline]
    pub(crate) fn check_deadline(&self) -> Result<(), String> {
        self.deadline.check()
    }

    /// Take the sticky abort. The scan loops break without an error
    /// channel of their own; their caller polls this once the loop exits.
    /// The sticky flag makes a missed poll harmless: the next
    /// `check_deadline` fires instead.
    pub(crate) fn take_deadline_error(&self) -> Option<String> {
        self.deadline.take_error()
    }

    /// json_parser.py's `skip_whitespaces`: advance `index` past whitespace.
    /// Like the number and comment runs, a long run reads the clock once per
    /// chunk instead of walking the whole run after the budget expires.
    pub(crate) fn skip_whitespaces(&mut self) -> Result<(), String> {
        let mut checkpoint = self.index;
        while let Some(c) = self.s.get(self.index) {
            if !crate::normalize_impl::is_py_whitespace(*c) {
                break;
            }
            self.index += 1;
            if self.index - checkpoint >= DEADLINE_FORCE_SCAN_CHARS {
                self.check_deadline_over(self.index - checkpoint)?;
                checkpoint = self.index;
            }
        }
        self.note_scan_distance(self.index - checkpoint);
        Ok(())
    }

    /// json_parser.py's `scroll_whitespaces`: the non-advancing twin: how
    /// far (in codepoints, from `index`) the whitespace run at `index + idx`
    /// extends. Returns the offset relative to `index` (idx plus the run).
    /// The traversed distance is charged so the next deadline check reads
    /// the clock after this non-advancing scan.
    pub(crate) fn scroll_whitespaces(&self, idx: usize) -> usize {
        let mut idx = idx;
        let start = idx;
        while let Some(c) = self.s.get(self.index + idx) {
            if crate::normalize_impl::is_py_whitespace(*c) {
                idx += 1;
            } else {
                break;
            }
        }
        self.note_scan_distance(idx - start);
        idx
    }

    /// The chunk gate for an O(n) scan loop that has its own error channel:
    /// charges the distance since the loop's last checkpoint and reads the
    /// clock through it. Callers keep their own checkpoint index and call
    /// this once per [`DEADLINE_FORCE_SCAN_CHARS`] traversed, so one long
    /// run (digits, whitespace, a comment tail) aborts within a chunk of
    /// expiry instead of running to its end first.
    #[inline]
    fn check_deadline_over(&self, traversed: usize) -> Result<(), String> {
        self.note_scan_distance(traversed);
        self.check_deadline()
    }

    /// json_parser.py's `skip_to_character`: advance a virtual cursor from
    /// `index + idx` until an unescaped target character (a target preceded
    /// by an even run of backslashes); returns the offset from `index` to
    /// that position, or the distance to the end when not found.
    ///
    /// Single-target scans (the engine's overwhelmingly common lookahead
    /// shape) take a branch-free scan loop: `position` to the next target
    /// or backslash: a pattern the optimizer vectorizes over the u32 char
    /// units, where the original branchy walk could not: then a bounded
    /// walk back over the preceding backslash run for the escape parity.
    /// The walk-back's total cost is bounded by the runs the scan skipped
    /// in bulk, so even backslash-dense input stays linear. Multi-target
    /// sets (CommaSkip's 5-6 char delimiter sets) keep the char walk.
    pub(crate) fn skip_to_character(&self, targets: &[char], idx: usize) -> usize {
        let n = self.s.len();
        let origin = self.index + idx;
        let mut i = origin;
        if let &[t] = targets {
            while i < n {
                let Some(found) = self.s.position_from(i, |c| c == t || c == '\\') else {
                    break;
                };
                i = found;
                if self.s[i] == t {
                    // The backslash run immediately before the candidate,
                    // clamped at the scan's start: the forward walk's
                    // counter begins at zero there, so backslashes before
                    // the start never count against the first candidates.
                    let run_start = self
                        .s
                        .rposition_before(i, |c| c != '\\')
                        .map_or(0, |p| p + 1)
                        .max(origin);
                    if (i - run_start).is_multiple_of(2) {
                        self.note_scan_distance(i - origin);
                        return i - self.index;
                    }
                    // Escaped target: parity consumed, continue fresh.
                    i += 1;
                } else {
                    // A backslash run: skip it whole; its parity covers
                    // exactly the next char, any outcome of which resumes
                    // the scan one past it (matched-and-odd is escaped,
                    // non-target resets, matched-and-even returned above).
                    let run_start = i;
                    while i < n && self.s[i] == '\\' {
                        i += 1;
                    }
                    let odd_run = (i - run_start) % 2 == 1;
                    if i < n && self.s[i] == t && !odd_run {
                        self.note_scan_distance(i - origin);
                        return i - self.index;
                    }
                    i += 1;
                }
            }
            self.note_scan_distance(n - origin);
            return n - self.index;
        }
        let start = origin;
        let mut backslashes = 0usize;
        while i < n {
            let ch = self.s[i];
            if ch == '\\' {
                backslashes += 1;
                i += 1;
                continue;
            }
            if targets.contains(&ch) && backslashes.is_multiple_of(2) {
                self.note_scan_distance(i - start);
                return i - self.index;
            }
            backslashes = 0;
            i += 1;
        }
        self.note_scan_distance(n - start);
        n - self.index
    }

    /// A scan of [`DEADLINE_FORCE_SCAN_CHARS`] or more is O(remaining)
    /// work between two sampled checks: the repeated-long-scan class the
    /// parser's quadratics are made of, so it forces the next check to
    /// read the clock (see `force_deadline_check`).
    #[inline]
    pub(crate) fn note_scan_distance(&self, traversed: usize) {
        #[cfg(test)]
        self.scan_distance.set(self.scan_distance.get() + traversed);
        self.deadline.note_scan_distance(traversed);
    }

    /// The test-only running total of [`Self::note_scan_distance`] charges
    /// (see the field docs): proves a classifier or lookahead reports what
    /// it traverses, so an expired budget aborts at the next check instead
    /// of after the next 256 O(1) iterations.
    #[cfg(test)]
    pub(crate) fn scan_distance(&self) -> usize {
        self.scan_distance.get()
    }

    /// Insert `ch` at absolute position `pos`: the duplicate-key split's
    /// edit. The gap movement is charged to the deadline meter (a backward
    /// jump is `O(distance)` work between two samples) and every memo keyed
    /// by an absolute position is dropped, since the insert shifts them all
    /// and breaks the `raw == s` invariant.
    pub(crate) fn insert_char(&mut self, pos: usize, ch: char) {
        let moved = self.s.insert(pos, ch);
        self.charge_buffer_edit(moved);
    }

    /// Replace `[from, to)` with `text`: the escaped-object repair's
    /// normalization splice. Same metering and invalidation as
    /// [`Self::insert_char`].
    pub(crate) fn splice_range(&mut self, from: usize, to: usize, text: &str) {
        let moved = self.s.splice(from, to, text);
        self.charge_buffer_edit(moved);
    }

    /// Charge one buffer edit: the gap movement is `O(distance)` work, so
    /// the next deadline check must read the clock, and the memo that the
    /// edit invalidated is dropped. Both splice sites share this.
    fn charge_buffer_edit(&mut self, moved: usize) {
        self.force_deadline_check();
        self.note_scan_distance(moved);
        self.invalidate_buffer_caches();
    }

    /// Drop every parser-level memo keyed by absolute buffer positions and
    /// the borrowed source, after a buffer splice rewrote `s`. The
    /// lookahead and closing-quote memos are pure buffer facts and `raw` no
    /// longer matches `s`, so all three must go together; both splice sites
    /// (`split_object_on_duplicate_key`'s insert and
    /// `repair_empty_object_result`'s normalization splice) share this single
    /// invalidation point.
    pub(crate) fn invalidate_buffer_caches(&mut self) {
        self.lookahead_cache.clear();
        self.fence_closing_quote_cache = [None; STRING_DELIMITERS.len()];
        self.raw = None;
    }

    /// json_context.py's `context.current`: the innermost context.
    pub(crate) fn ctx_current(&self) -> Option<Ctx> {
        self.context.last().copied()
    }

    /// json_context.py's `context.empty`.
    pub(crate) fn ctx_empty(&self) -> bool {
        self.context.is_empty()
    }

    /// `ContextValues.X in self.context.context`: anywhere in the stack.
    pub(crate) fn ctx_has(&self, ctx: Ctx) -> bool {
        self.context.contains(&ctx)
    }

    /// `with self.context.enter(X)`'s `__enter__`.
    pub(crate) fn ctx_push(&mut self, ctx: Ctx) {
        self.context.push(ctx);
    }

    /// `with self.context.enter(X)`'s `__exit__` (and `context.reset()`):
    /// pop the innermost context.
    pub(crate) fn ctx_pop(&mut self) {
        self.context.pop();
    }

    /// json_context.py's `context.clear()`.
    pub(crate) fn ctx_clear(&mut self) {
        self.context.clear();
    }

    /// The depth guard shared by parse_json's container branches: raises
    /// upstream's normalized message at the cap (see the struct docs).
    pub(crate) fn enter_depth(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_NESTING {
            return Err("Input nesting exceeds the supported parser recursion depth.".into());
        }
        Ok(())
    }

    pub(crate) fn leave_depth(&mut self) {
        self.depth -= 1;
    }

    // =====================================================================
    // json_parser.py below the utility methods (plus parse_number.py and
    // parse_comment.py): the parse orchestration: parse/parse_with_schema,
    // the top-level multi-value loop, the salvage fragment loop, the
    // strict-suffix fast path, and the number/comment fallbacks. The
    // string/object/array/parenthesized parse methods live in the sibling
    // files, per this file's module docs.
    // =====================================================================

    /// json_parser.py's `parse`: the plain top-level parse: no schema, the
    /// default finalize/record flags (upstream passes the bound method with
    /// all-default arguments).
    pub(crate) fn parse(&mut self) -> Result<Value, String> {
        self.parse_top_level(|p| p.parse_json(None, "$", true, false))
    }

    /// json_parser.py's `parse_with_schema`: schema-guided parsing. The
    /// repairer is attached at construction (upstream passes it in here;
    /// tors attaches it in `Parser::new` so the nested `parse_object`/
    /// `parse_array` calls can reach it through `self`). Standard mode runs
    /// the ordinary top-level loop with the root schema in hand; salvage
    /// mode runs the fragment loop.
    pub(crate) fn parse_with_schema(&mut self) -> Result<Value, String> {
        let Some(repairer) = self.schema_repairer.as_ref() else {
            // Unreachable from repair(): parse_with_schema is only called
            // with a schema attached.
            return Err("parse_with_schema requires a schema".into());
        };
        let is_salvage = repairer.is_salvage();
        if is_salvage {
            return self.parse_top_level_salvage_with_schema();
        }
        // The shared handle keeps the repairer's own heap-stable root tree
        // referenced across the whole loop while the parser is &mut.
        let root = repairer.root_handle();
        self.parse_top_level(|p| p.parse_json(Some(root.as_ref()), "$", true, false))
    }

    /// json_parser.py's `_parse_top_level`: parse one element, and when the
    /// parser stopped early, keep collecting the sequential top-level values
    /// that follow: a comma-separated sequence stays a list, a repeated
    /// (non-comma-separated) object is an update that replaces the previous
    /// value, falsy in-betweens are dropped: unwrapping back to the single
    /// element when nothing more was found.
    fn parse_top_level(
        &mut self,
        mut parse_element: impl FnMut(&mut Self) -> Result<Value, String>,
    ) -> Result<Value, String> {
        let mut json = parse_element(&mut *self)?;
        if self.has_more_input() {
            // The parser returned early: there may be more JSON elements.
            let mut items = vec![json];
            while self.has_more_input() {
                self.ctx_clear();
                self.deferred_contexts.clear();
                let is_comma_separated = self.next_top_level_value_is_comma_separated();
                let element_start_index = self.index;
                let j = parse_element(&mut *self)?;
                if self.strict && self.index > element_start_index {
                    return Err("Multiple top-level JSON elements found in strict mode.".into());
                }
                if j.is_truthy() {
                    let is_update = !is_comma_separated
                        && items.last().is_some_and(|last| last.is_same_object(&j));
                    if is_update {
                        // A repeated object is an update: keep the newest.
                        items.pop();
                    } else if items.last().is_some_and(|last| !last.is_truthy()) {
                        // The previous slot holds nothing worth keeping.
                        items.pop();
                    }
                    items.push(j);
                } else {
                    // No value found here: nudge the cursor so an element
                    // that parsed to "" without consuming input still
                    // advances one character per iteration.
                    self.index += 1;
                }
            }
            json = if items.len() == 1 {
                // No more elements: return the element without the array.
                items.remove(0)
            } else {
                Value::Array(items)
            };
        }
        Ok(json)
    }

    /// json_parser.py's `_parse_top_level_salvage_with_schema`: return the
    /// first top-level fragment that survives schema repair and validation,
    /// skipping (and remembering the error of) every fragment that does
    /// not. `parse_json` is what advances the cursor past each fragment,
    /// so the loop always makes progress.
    fn parse_top_level_salvage_with_schema(&mut self) -> Result<Value, String> {
        let root = match self.schema_repairer.as_ref() {
            Some(repairer) => repairer.root_handle(),
            None => return Err("parse_with_schema requires a schema".into()),
        };
        let mut last_error: Option<String> = None;
        while self.has_more_input() {
            self.ctx_clear();
            self.deferred_contexts.clear();
            let value = self.parse_json(Some(root.as_ref()), "$", false, true)?;
            if !self.last_parse_found_value {
                break;
            }
            let attempt: Result<Value, String> = self.with_repairer(|repairer| {
                let Some(repairer) = repairer else {
                    return Err("parse_with_schema requires a schema".into());
                };
                let repaired = repairer.repair_value(value, root.as_ref(), "$")?;
                repairer.validate(&repaired, root.as_ref())?;
                Ok(repaired)
            });
            match attempt {
                Ok(repaired) => return Ok(repaired),
                Err(exc) => {
                    last_error = Some(exc);
                    if !self.has_more_input() {
                        break;
                    }
                    // Fragment skipped: it did not match the schema while
                    // salvaging; try the next one. Upstream logs the skip;
                    // §6.4's diagnostic vocabulary maps it to
                    // "skip_fragment".
                    self.with_repairer(|repairer| {
                        if let Some(repairer) = repairer {
                            repairer.record(
                                "skip_fragment",
                                || "$".into(),
                                || {
                                    "Skipped fragment: it did not match the schema while salvaging"
                                        .into()
                                },
                                || None,
                                || None,
                                || None,
                            );
                        }
                    });
                    continue;
                }
            }
        }
        match last_error {
            Some(err) => Err(err),
            None => Ok(Value::Str(String::new())),
        }
    }

    /// json_parser.py's `_next_top_level_value_is_comma_separated`: is the
    /// next top-level value separated from the previous one by a comma:
    /// either one right after the cursor (across whitespace) or one right
    /// before it (a separator the previous value left dangling).
    fn next_top_level_value_is_comma_separated(&self) -> bool {
        let idx = self.scroll_whitespaces(0);
        if self.get(idx as isize) == Some(',') {
            return true;
        }
        let mut idx = self.index as isize - 1;
        while idx >= 0
            && self
                .s
                .get(idx as usize)
                .is_some_and(|&c| is_py_whitespace(c))
        {
            idx -= 1;
        }
        idx >= 0 && self.s.get(idx as usize) == Some(&',')
    }

    /// json_parser.py's `_initial_container_has_non_comma_trailing_content`:
    /// the gate for the strict-suffix fast path. It returns `true` unless
    /// the cursor is at the very start of the input and the first container
    /// closes balanced with only a comma (or nothing but whitespace)
    /// behind it: exactly the shapes where one `raw_decode` of the rest
    /// would not capture the same value the multi-value top-level loop
    /// should build. Mismatched or premature closers return `false` (the
    /// input is not "one valid value plus trailing junk"; let the repair
    /// parser handle it). Upstream also short-circuits to `true` for the
    /// file-wrapper flavor of the input; json_fd is None for every tors
    /// input, so that arm is always true and folded into the index check.
    fn initial_container_has_non_comma_trailing_content(&self) -> bool {
        if self.index != 0 {
            // Not at the start of the input: there is no "initial
            // container" to inspect, so the gate is open.
            return true;
        }
        let mut containers: Vec<char> = Vec::new();
        let mut in_string = false;
        let mut escaped = false;
        for (pos, &ch) in self.s.iter().enumerate() {
            if in_string {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_string = false;
                }
                continue;
            }
            if ch == '"' {
                in_string = true;
            } else if ch == '{' || ch == '[' {
                containers.push(ch);
            } else if ch == '}' || ch == ']' {
                let Some(open) = containers.pop() else {
                    // A closer with nothing open: mismatched delimiters.
                    return false;
                };
                let expected = if open == '{' { '}' } else { ']' };
                if ch != expected {
                    return false;
                }
                if containers.is_empty() {
                    // The initial container closed: there is trailing
                    // content iff something other than a comma separator
                    // follows it.
                    let mut trailing = pos + 1;
                    while self.s.get(trailing).is_some_and(|&c| is_py_whitespace(c)) {
                        trailing += 1;
                    }
                    return self.s.get(trailing).is_some_and(|&c| c != ',');
                }
            }
        }
        // The first container never closed: not the fast-path shape either.
        false
    }

    /// json_parser.py's `_try_parse_valid_json_value`: after the repair
    /// parser has skipped garbage onto a `{` or `[`, one `raw_decode` probe
    /// may claim the rest of the input as a single valid JSON value (at
    /// most once per Parser, only outside any container). `Ok(None)` means the
    /// probe did not fire or failed, and the caller falls through to the
    /// ordinary repair branches.
    fn try_parse_valid_json_value(&mut self) -> Result<Option<Value>, String> {
        if !self.try_valid_json_suffix || self.has_tried_valid_json_suffix || !self.ctx_empty() {
            return Ok(None);
        }
        self.has_tried_valid_json_suffix = true;
        // strict.rs parses &str, so materialize the tail as a String once.
        // The probe fires at most once per Parser, and both passes below
        // share this single tail allocation.
        let tail: String = self.s.iter_range(self.index, self.s.len()).collect();
        // Reject a late syntax defect without building a Value tree that
        // ordinary repair would immediately discard. Successful probes pay
        // an allocation-free validation pass before the building decode.
        // Both passes sample this parser's clock, so a many-MB suffix cannot
        // run the probe unmetered.
        self.force_deadline_check();
        self.check_deadline()?;
        let meter = self.deadline_armed().then_some(&self.deadline);
        match super::strict::validate_raw_decode_with_deadline(&tail, 0, meter) {
            Ok(()) => {}
            Err(super::strict::StrictError::DeadlineExceeded(payload)) => return Err(payload),
            Err(super::strict::StrictError::Invalid) => {
                self.note_scan_distance(tail.len());
                return Ok(None);
            }
        }
        // Keep the validation and building passes from becoming two
        // consecutive unbounded O(n) units: each samples the clock on its
        // own, and the forced check between them reads it before the second
        // starts.
        self.force_deadline_check();
        self.check_deadline()?;
        let (value, end) = match super::strict::raw_decode_with_deadline(&tail, 0, meter) {
            Ok(decoded) => decoded,
            Err(super::strict::StrictError::DeadlineExceeded(payload)) => return Err(payload),
            Err(super::strict::StrictError::Invalid) => {
                self.note_scan_distance(tail.len());
                return Ok(None);
            }
        };
        self.index += end;
        Ok(Some(value))
    }

    /// json_parser.py's `parse_json`: parse the next JSON value and, when
    /// configured, enforce schema constraints over it. `finalize_schema`
    /// runs the schema layer over the parsed value (upstream's default; the
    /// salvage loop defers it to its own repair+validate pass);
    /// `record_top_level_value` drives the salvage loop's "was a value
    /// actually found here" flag.
    pub(crate) fn parse_json(
        &mut self,
        schema: Option<&Value>,
        path: &str,
        finalize_schema: bool,
        record_top_level_value: bool,
    ) -> Result<Value, String> {
        if record_top_level_value {
            self.last_parse_found_value = false;
        }
        if !self.deferred_contexts.is_empty() {
            // An object/array repair rewound the cursor mid-container: re-
            // enter with the deferred contexts on the context stack. Like
            // upstream's ExitStack, they come back off when the recursive
            // call returns (error paths included), and the deferred list
            // itself stays taken.
            let deferred = std::mem::take(&mut self.deferred_contexts);
            for ctx in &deferred {
                self.ctx_push(*ctx);
            }
            let result = self.parse_json(schema, path, finalize_schema, record_top_level_value);
            for _ in 0..deferred.len() {
                self.ctx_pop();
            }
            return result;
        }

        let root_handle = self
            .schema_repairer
            .as_ref()
            .map(SchemaRepairer::root_handle);
        let (repairer_active, resolved_schema) =
            match (self.schema_repairer.as_ref(), root_handle.as_deref()) {
                (Some(_), Some(root)) => resolve_schema_for_parse(root, schema)?,
                _ => (false, schema),
            };
        // json_parser.py's `check_initial_quote`: a top-level quote the
        // dispatch loop is about to discard may be a dropped opening `{`.
        // Only the initial top-level call at index 0 can arm it (recursive
        // and re-entry calls start past index 0 or in a container
        // context), and the first quote disarms it (below), so later
        // quoted prose never starts this recovery.
        let mut check_initial_quote = self.index == 0 && self.ctx_empty();

        loop {
            self.check_deadline()?;
            // None means that we are at the end of the string provided.
            let Some(ch) = self.cur() else {
                return Ok(Value::Str(String::new()));
            };
            // One-shot strict fast path: the rest of the input may just be
            // one valid JSON value with junk behind it.
            if self.try_valid_json_suffix
                && (ch == '{' || ch == '[')
                && self.initial_container_has_non_comma_trailing_content()
                && let Some(value) = self.try_parse_valid_json_value()?
            {
                return self.finalize_parsed_value(
                    value,
                    repairer_active,
                    resolved_schema,
                    path,
                    finalize_schema,
                    record_top_level_value,
                );
            }
            // <object> starts with '{'
            if ch == '{' {
                self.index += 1;
                self.enter_depth()?;
                let parsed = if repairer_active {
                    self.parse_object(resolved_schema, path)
                } else {
                    // Upstream's no-arg call also resets the path to "$".
                    self.parse_object(None, "$")
                };
                self.leave_depth();
                return self.finalize_parsed_value(
                    parsed?,
                    repairer_active,
                    resolved_schema,
                    path,
                    finalize_schema,
                    record_top_level_value,
                );
            }
            // <array> starts with '['
            if ch == '[' {
                self.index += 1;
                self.enter_depth()?;
                let parsed = if repairer_active {
                    self.parse_array(resolved_schema, path, ']')
                } else {
                    self.parse_array(None, "$", ']')
                };
                self.leave_depth();
                return self.finalize_parsed_value(
                    parsed?,
                    repairer_active,
                    resolved_schema,
                    path,
                    finalize_schema,
                    record_top_level_value,
                );
            }
            // Python tuple literals and grouped values start with '('
            if ch == '(' {
                // Keep top-level tuple detection conservative so inline
                // prose like "note (clarification):" does not hijack later
                // JSON blocks.
                if !self.ctx_empty() || self.top_level_parenthesized_can_start_value() {
                    self.enter_depth()?;
                    let parsed = if repairer_active {
                        self.parse_parenthesized(resolved_schema, path)
                    } else {
                        self.parse_parenthesized(None, "$")
                    };
                    self.leave_depth();
                    return self.finalize_parsed_value(
                        parsed?,
                        repairer_active,
                        resolved_schema,
                        path,
                        finalize_schema,
                        record_top_level_value,
                    );
                }
                self.index += 1;
                continue;
            }
            // <string> starts with a quote (or a bare word): only inside a
            // container; at the top level those are prose to skip past.
            if !self.ctx_empty() && (STRING_DELIMITERS.contains(&ch) || ch.is_alphabetic()) {
                let parsed = self.parse_string();
                return self.finalize_parsed_value(
                    parsed?,
                    repairer_active,
                    resolved_schema,
                    path,
                    finalize_schema,
                    record_top_level_value,
                );
            }
            // <number> starts with [0-9] or minus or '.': likewise only
            // inside a container. isdigit is ASCII-only here (documented
            // divergence: non-ASCII digits never enter the number path).
            if !self.ctx_empty() && (ch.is_ascii_digit() || ch == '-' || ch == '.') {
                let parsed = self.parse_number();
                return self.finalize_parsed_value(
                    parsed?,
                    repairer_active,
                    resolved_schema,
                    path,
                    finalize_schema,
                    record_top_level_value,
                );
            }
            if matches!(ch, '#' | '/') {
                let parsed = self.parse_comment(record_top_level_value);
                // record_top_level_value is deliberately not forwarded: the
                // parse_json re-entry inside parse_comment already recorded
                // whether a value was found behind the comments (and an
                // empty-context comment-only result must not record one).
                return self.finalize_parsed_value(
                    parsed?,
                    repairer_active,
                    resolved_schema,
                    path,
                    finalize_schema,
                    false,
                );
            }
            // Probe a dropped opening `{` only where normal dispatch
            // would discard the initial quote; later quoted prose must
            // not start this recovery.
            if check_initial_quote && STRING_DELIMITERS.contains(&ch) {
                check_initial_quote = false;
                if let Some(value) = self.try_parse_missing_opening_object(ch)? {
                    return self.finalize_parsed_value(
                        value,
                        repairer_active,
                        resolved_schema,
                        path,
                        finalize_schema,
                        record_top_level_value,
                    );
                }
            }
            // If everything else fails, we just ignore and move on.
            self.index += 1;
        }
    }

    /// json_parser.py's `_try_parse_missing_opening_object`: recover a
    /// top-level object whose opening `{` was dropped (e.g. `"": 0}`),
    /// accepting a single `{` insertion only when `"{" + input` decodes as
    /// one complete strict JSON object. `Ok(None)` means the insertion is
    /// insufficient and ordinary repair continues (strict mode does not
    /// raise: upstream raises only when the insertion suffices). The
    /// validation pre-pass allocates nothing and both passes sample the
    /// shared deadline, so an expired budget aborts promptly instead of
    /// paying for a whole-document decode.
    fn try_parse_missing_opening_object(
        &mut self,
        delimiter: char,
    ) -> Result<Option<Value>, String> {
        // Only a double quote can open a strict JSON object key.
        if delimiter != '"' {
            return Ok(None);
        }
        // Validate and decode the borrowed UTF-8 source directly: no
        // `"{" + s` copy is ever built. `raw` is cleared by both
        // buffer-mutating splices, and this probe only runs at the initial
        // top-level quote, so the borrow always matches the buffer.
        let Some(raw) = self.raw else {
            return Ok(None);
        };
        // Only whitespace may precede the initial quote.
        if !self.s.range_all(0, self.index, is_py_whitespace) {
            return Ok(None);
        }
        // The last non-whitespace character of the whole input is '}': the
        // cheap O(trailing-ws) guard rejects every other quote-led input
        // before the validator has to scan it.
        let mut end_offset = self.s.len() as isize - self.index as isize - 1;
        while end_offset > 0 && is_py_whitespace(self.s[self.index + end_offset as usize]) {
            end_offset -= 1;
        }
        if self.get(end_offset) != Some('}') {
            return Ok(None);
        }
        // An already-expired budget (however much of it `Parser::new`'s
        // full-buffer copy burned) aborts before the validation scan.
        self.force_deadline_check();
        self.check_deadline()?;
        // Require a single insertion to explain the whole input: the
        // zero-allocation strict validator treats `{` as already consumed,
        // so it runs the exact grammar of `loads_strict("{" + input)` (full
        // consumption + the ASCII-whitespace tail contract included)
        // without materializing a `Value` tree on failure or in strict mode.
        let meter = self.deadline_armed().then_some(&self.deadline);
        match super::strict::validate_strict_object_body(raw, meter) {
            Ok(()) => {}
            Err(super::strict::StrictError::DeadlineExceeded(payload)) => return Err(payload),
            Err(super::strict::StrictError::Invalid) => {
                // No `Value` tree was allocated; make the next dispatch
                // check read the clock after this O(n) scan.
                self.note_scan_distance(raw.len());
                return Ok(None);
            }
        }
        if self.strict {
            // An expired budget aborts with TimeoutError, not this
            // ValueError: force the next check to read the clock first.
            self.force_deadline_check();
            self.check_deadline()?;
            return Err("Missing opening object brace in strict mode.".into());
        }
        match super::strict::loads_strict_object_body(raw, meter) {
            Ok(value) => {
                self.index = self.s.len();
                Ok(Some(value))
            }
            Err(super::strict::StrictError::DeadlineExceeded(payload)) => Err(payload),
            // Unreachable: the validation pass just accepted the same
            // bytes under the same grammar. Kept panic-free for the fuzz
            // target, and the fall-through repairs the input normally.
            Err(super::strict::StrictError::Invalid) => {
                self.note_scan_distance(raw.len());
                Ok(None)
            }
        }
    }

    /// json_parser.py's `_finalize_parsed_value`: the common tail of every
    /// parse_json branch: record that a value was found (the salvage
    /// loop's flag), and when schema-guided and finalizing, run the schema
    /// layer's repair over the value.
    fn finalize_parsed_value(
        &mut self,
        value: Value,
        repairer_active: bool,
        schema: Option<&Value>,
        path: &str,
        finalize_schema: bool,
        record_top_level_value: bool,
    ) -> Result<Value, String> {
        if record_top_level_value {
            self.last_parse_found_value = true;
        }
        if !repairer_active || !finalize_schema {
            return Ok(value);
        }
        self.with_repairer(|repairer| match (repairer, schema) {
            (Some(repairer), Some(schema)) => repairer.repair_value(value, schema, path),
            // Unreachable: the resolver only reports an active repairer
            // with a resolved schema in hand. Kept panic-free rather than
            // unreachable!(): this parser is a fuzz target.
            _ => Ok(value),
        })
    }

    /// Take the schema repairer out of `self`, run `f` on it, put it back.
    /// Every schema-layer call needs `&mut SchemaRepairer` while the parser
    /// state around it needs `&mut self`: take/put-back is the only shape
    /// that satisfies both without cloning the repairer. Restoring it on
    /// every path (including `f`'s Err) matters: `repair()` still needs the
    /// repairer afterwards for its final validation.
    fn with_repairer<T>(&mut self, f: impl FnOnce(Option<&mut SchemaRepairer>) -> T) -> T {
        let mut taken = std::mem::take(&mut self.schema_repairer);
        let out = f(taken.as_mut());
        self.schema_repairer = taken;
        out
    }

    /// parse_number.py's `parse_number`: a "number" is whatever run of
    /// number chars (`is_number_run_char`) sits at the cursor: then the
    /// fallbacks sort out the runs that only look like numbers (currency
    /// "1,000", fractions "1/2", ranges "10-20", trailing separators),
    /// which come back as strings.
    fn parse_number(&mut self) -> Result<Value, String> {
        let number_start_index = self.index;
        let mut number_str = String::new();
        let is_array = self.ctx_current() == Some(Ctx::Array);
        // The run is O(n): sample the clock once per chunk so a multi-MB
        // digit run aborts within a chunk of expiry instead of finishing
        // first.
        let mut checkpoint = self.index;
        while let Some(ch) = self.cur() {
            // A '+' or '-' is a number char ONLY as an exponent sign: the
            // char directly after 'e'/'E' ('1e+84' is one number; the
            // oracle 0.63.5's own tokenizer fixed the same split bug).
            // Everywhere else it terminates the run. The preceding emitted
            // char is the last byte: every accumulated char is ASCII
            // (`is_number_run_char` plus the exponent signs), so the byte
            // peek is exact and constant time by construction rather than
            // by std's `Chars::last` override.
            let sign_after_exponent = matches!(ch, '+' | '-')
                && number_str
                    .as_bytes()
                    .last()
                    .is_some_and(|p| *p == b'e' || *p == b'E');
            if (!is_number_run_char(ch) && !sign_after_exponent) || (is_array && ch == ',') {
                break;
            }
            // Python digit-group underscores are consumed but not kept.
            if ch != '_' {
                number_str.push(ch);
            }
            self.index += 1;
            if self.index - checkpoint >= DEADLINE_FORCE_SCAN_CHARS {
                self.check_deadline_over(self.index - checkpoint)?;
                checkpoint = self.index;
            }
        }
        if self.cur().is_some_and(|ch| ch.is_alphabetic()) {
            // This was a string instead, sorry. Rewind to the run's START
            // index — absolute, upstream 0.63.5's `self.index =
            // number_start_index` — rather than backing off over the
            // accumulated characters. The run's underscores were consumed
            // but never pushed onto `number_str`, so rewinding to the run
            // start is what keeps them inside the reparsed string
            // ('{"k": 12_abc}' -> "12_abc"); backing off by
            // len(number_str) would land len(underscores) past it and
            // drop them ('12_abc' -> "2_abc").
            self.index = number_start_index;
            return self.parse_string();
        }
        if matches!(
            // ASCII-only accumulation again: the byte peek is the exact
            // last emitted char.
            number_str.as_bytes().last(),
            Some(b'-') | Some(b'e') | Some(b'E') | Some(b'/') | Some(b',') | Some(b'+')
        ) {
            // The number ends with a character that cannot end a number or
            // currency: rolling back one. A trailing '+' or '-' is a
            // dangling exponent sign ('1e+' -> the string "1e", the
            // oracle's own shape); the '-' case also covers a bare
            // trailing minus.
            number_str.pop();
            self.index -= 1;
        }
        if number_str.contains(',') {
            return Ok(Value::Str(number_str));
        }
        if number_str.contains('.') || number_str.contains('e') || number_str.contains('E') {
            return match number_str.parse::<f64>() {
                Ok(f) => Ok(Value::Float(f)),
                Err(_) => Ok(Value::Str(number_str)),
            };
        }
        match number_str.parse::<i64>() {
            Ok(n) => Ok(Value::Int(n)),
            // Python's int() is unbounded: an out-of-i64-range run becomes
            // BigInt on normalized decimal text; empty/garbage runs fall
            // back to the string itself.
            Err(_) => match normalize_big_int_text(&number_str) {
                Some(text) => Ok(Value::BigInt(text)),
                None => Ok(Value::Str(number_str)),
            },
        }
    }

    /// parse_comment.py's `parse_comment`: skip code-like comments:
    /// `# ...`, `// ...`, `/* ... */`, and return an empty string so they
    /// do not interfere with the actual JSON elements. At the top level
    /// (empty context) all consecutive comments are consumed here and
    /// `parse_json` is re-entered once afterwards; inside a container the
    /// comment is skipped and the caller carries on from the terminator.
    pub(crate) fn parse_comment(&mut self, record_top_level_value: bool) -> Result<Value, String> {
        self.comment_depth += 1;
        let result = if self.comment_depth > MAX_NESTING {
            Err("Input nesting exceeds the supported parser recursion depth.".into())
        } else {
            self.parse_comment_inner(record_top_level_value)
        };
        self.comment_depth -= 1;
        result
    }

    fn parse_comment_inner(&mut self, record_top_level_value: bool) -> Result<Value, String> {
        loop {
            let ch = self.cur();
            let mut termination_characters = vec!['\n', '\r'];
            if self.ctx_has(Ctx::Array) {
                termination_characters.push(']');
            }
            if self.ctx_has(Ctx::ObjectValue) {
                termination_characters.push('}');
            }
            if self.ctx_has(Ctx::ObjectKey) {
                termination_characters.push(':');
            }
            match ch {
                // Line comment starting with '#' runs to the newline or a
                // container terminator (the terminator itself is left in
                // place for the caller).
                Some('#') => {
                    let mut checkpoint = self.index;
                    while self
                        .cur()
                        .is_some_and(|c| !termination_characters.contains(&c))
                    {
                        self.index += 1;
                        if self.index - checkpoint >= DEADLINE_FORCE_SCAN_CHARS {
                            self.check_deadline_over(self.index - checkpoint)?;
                            checkpoint = self.index;
                        }
                    }
                }
                Some('/') => match self.get(1) {
                    // Line comment starting with '//': these terminate on
                    // newlines only, ignoring the container terminators.
                    Some('/') => {
                        self.index += 2;
                        let mut checkpoint = self.index;
                        while self.cur().is_some_and(|c| c != '\n' && c != '\r') {
                            self.index += 1;
                            if self.index - checkpoint >= DEADLINE_FORCE_SCAN_CHARS {
                                self.check_deadline_over(self.index - checkpoint)?;
                                checkpoint = self.index;
                            }
                        }
                    }
                    // Block comment '/* ... */', or to the end of the
                    // string when the closer never comes.
                    Some('*') => {
                        self.index += 2;
                        // Upstream checks the accumulated comment text for
                        // endswith("*/"); tracking the previous character
                        // (seeded with the opener's '*') is that check
                        // exactly: including the quirk that "/*/" closes
                        // on its third character.
                        let mut prev = '*';
                        let mut checkpoint = self.index;
                        // Unclosed block comment at end-of-string.
                        while let Some(c) = self.cur() {
                            self.index += 1;
                            if prev == '*' && c == '/' {
                                break;
                            }
                            prev = c;
                            if self.index - checkpoint >= DEADLINE_FORCE_SCAN_CHARS {
                                self.check_deadline_over(self.index - checkpoint)?;
                                checkpoint = self.index;
                            }
                        }
                    }
                    // A standalone '/' that is not part of a comment: skip
                    // it so the scan cannot loop on the same character.
                    _ => {
                        self.index += 1;
                    }
                },
                _ => {}
            }
            if self.ctx_empty() {
                // Avoid a parse_json -> parse_comment -> parse_json chain
                // for long runs of top-level comments; re-enter only once
                // after consuming them all.
                self.skip_whitespaces()?;
                if matches!(self.cur(), Some('#') | Some('/')) {
                    continue;
                }
                return self.parse_json(None, "$", true, record_top_level_value);
            }
            break;
        }
        Ok(Value::Str(String::new()))
    }

    /// Hand the schema repairer back to `repair()` for the final validation
    /// (and diagnostics collection) after parsing.
    pub(crate) fn take_repairer(&mut self) -> Option<SchemaRepairer> {
        std::mem::take(&mut self.schema_repairer)
    }

    /// `self.index < len(self.json_str)`: is there input left to parse?
    fn has_more_input(&self) -> bool {
        self.index < self.s.len()
    }
}

/// The BigInt fallback for `parse_number`'s int path: Python's `int()` is
/// unbounded, so tors holds out-of-i64-range integers as normalized decimal
/// text (see `Value::BigInt`). A pure sign+digits run normalizes (optional
/// '-', digits, no leading zeros, `-0`/all-zeros -> "0"); anything else
/// (empty, a lone '-', interleaved garbage like "1-2") returns None so the
/// caller falls back to the raw string: Python's ValueError branch.
/// Shared with the schema layer's exact string→integer coercion.
pub(crate) fn normalize_big_int_text(number_str: &str) -> Option<String> {
    let (negative, digits) = match number_str.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, number_str),
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let magnitude = digits.trim_start_matches('0');
    if magnitude.is_empty() {
        return Some("0".to_string());
    }
    Some(if negative {
        format!("-{magnitude}")
    } else {
        magnitude.to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::super::DEADLINE_TAG;
    use super::*;

    /// The reference char-walk skip_to_character (the multi-target arm's
    /// loop, spelled for any target count): the single-target fast path is
    /// verified against it exhaustively.
    fn skip_to_character_reference(s: &[char], start: usize, targets: &[char]) -> usize {
        let n = s.len();
        let mut i = start;
        let mut backslashes = 0usize;
        while i < n {
            let ch = s[i];
            if ch == '\\' {
                backslashes += 1;
                i += 1;
                continue;
            }
            if targets.contains(&ch) && backslashes.is_multiple_of(2) {
                return i;
            }
            backslashes = 0;
            i += 1;
        }
        n
    }

    #[test]
    fn single_target_fast_path_matches_the_char_walk_exhaustively() {
        // Every string of length <= 6 over the lookahead-steering alphabet,
        // every start position, three single-target spellings (the ASCII
        // delimiter, the bracket, a smart-quote outer): the vectorized
        // fast path must return the reference walk's exact position:
        // same match, same not-found distance.
        let alphabet = ['[', ']', '{', '}', '"', '\\', 'x', '„', '”'];
        for len in 0..=6usize {
            for combo in 0..alphabet.len().pow(len as u32) {
                let mut digits = combo;
                let text: String = (0..len)
                    .map(|_| {
                        let c = alphabet[digits % alphabet.len()];
                        digits /= alphabet.len();
                        c
                    })
                    .collect();
                // Both buffer states: unedited (one contiguous half) and
                // split by an edit (two halves the scan must cross).
                for edited in [false, true] {
                    let mut parser = Parser::new(&text, false, None);
                    if edited {
                        parser.insert_char(len / 2, '#');
                    }
                    let s: Vec<char> = parser.s.iter().copied().collect();
                    for &t in &['"', ']', '”'] {
                        for start in 0..=s.len() {
                            let fast = parser.skip_to_character(&[t], start);
                            let want = skip_to_character_reference(&s, start, &[t]);
                            assert_eq!(
                                fast, want,
                                "fast path diverged on s={s:?} start={start} target={t:?} edited={edited}"
                            );
                        }
                    }
                }
            }
        }
    }

    fn parse_ok(raw: &str) -> Value {
        Parser::new(raw, false, None)
            .parse()
            .expect("plain parse should not fail")
    }

    fn s(text: &str) -> Value {
        Value::Str(text.to_string())
    }

    fn obj(entries: &[(&str, Value)]) -> Value {
        Value::Object(
            entries
                .iter()
                .map(|(key, value)| (key.to_string(), value.clone()))
                .collect(),
        )
    }

    #[test]
    fn parse_number_basics() {
        // test_parse_number.py::test_parse_number
        // "1" and "1.2" are valid JSON, so upstream's answers come from the
        // json.loads fast path; the same number runs are exercised here by
        // calling parse_number in the object-value context parse_json
        // would have used for them.
        let mut p = Parser::new("1", false, None);
        p.ctx_push(Ctx::ObjectValue);
        assert_eq!(p.parse_number(), Ok(Value::Int(1)));
        let mut p = Parser::new("1.2", false, None);
        p.ctx_push(Ctx::ObjectValue);
        assert_eq!(p.parse_number(), Ok(Value::Float(1.2)));
        assert_eq!(
            parse_ok(r#"{"value": 82_461_110}"#),
            obj(&[("value", Value::Int(82_461_110))])
        );
        assert_eq!(
            parse_ok(r#"{"value": 1_234.5_6}"#),
            obj(&[("value", Value::Float(1234.56))])
        );
    }

    #[test]
    fn parse_number_int_overflow_becomes_normalized_bigint() {
        // tors-native pin: Python's unbounded int() past i64's range
        // (upstream has no such case; i64::MAX + 1 and i64::MIN - 1)
        let mut p = Parser::new("9223372036854775808", false, None);
        p.ctx_push(Ctx::ObjectValue);
        assert_eq!(
            p.parse_number(),
            Ok(Value::BigInt("9223372036854775808".into()))
        );
        let mut p = Parser::new("-9223372036854775809", false, None);
        p.ctx_push(Ctx::ObjectValue);
        assert_eq!(
            p.parse_number(),
            Ok(Value::BigInt("-9223372036854775809".into()))
        );
    }

    #[test]
    fn parse_number_exponent_signs_and_underscore_interplay() {
        // The sign family: a '+'/'-' joins the run only when the last
        // EMITTED char is 'e'/'E', and a consumed-but-unpushed underscore
        // before the sign reads the same way ('1e_+5' parses exactly
        // like '1e+5').
        for (raw, want) in [
            ("1e+84", Value::Float(1e84)),
            ("1E-3", Value::Float(0.001)),
            ("1e_+5", Value::Float(1e5)),
        ] {
            let mut p = Parser::new(raw, false, None);
            p.ctx_push(Ctx::ObjectValue);
            assert_eq!(p.parse_number(), Ok(want.clone()), "{raw:?}");
        }
    }

    #[test]
    fn parse_number_punctuation_dense_minus_run_is_one_fallback_string() {
        // A minus-dense run: no '-' follows an 'e', so the whole shape
        // stays one run and comes back as the fallback string (the
        // BigInt normalizer rejects interleaved signs).
        let mut p = Parser::new("1-1-1-1", false, None);
        p.ctx_push(Ctx::ObjectValue);
        assert_eq!(p.parse_number(), Ok(s("1-1-1-1")));
        // A trailing '-' cannot end a number: exactly one char rolls
        // back onto the cursor.
        let mut p = Parser::new("1-1-1-", false, None);
        p.ctx_push(Ctx::ObjectValue);
        assert_eq!(p.parse_number(), Ok(s("1-1-1")));
        assert_eq!(p.index, 5, "the popped '-' is back under the cursor");
    }

    #[test]
    fn parse_number_rolls_back_one_trailing_non_terminator() {
        // Every char that cannot end a number or currency pops back off:
        // a dangling exponent sign leaves "1e" (the oracle's own shape),
        // the rest re-expose the bare digit for structural reprocessing.
        for (raw, want) in [
            ("1-", Value::Int(1)),
            ("1e", Value::Int(1)),
            ("1E", Value::Int(1)),
            ("1/", Value::Int(1)),
            ("1,", Value::Int(1)),
            ("1+", Value::Int(1)),
            ("1e+", s("1e")),
            ("1e-", s("1e")),
        ] {
            let mut p = Parser::new(raw, false, None);
            p.ctx_push(Ctx::ObjectValue);
            assert_eq!(p.parse_number(), Ok(want.clone()), "{raw:?}");
        }
    }

    #[test]
    fn parse_number_array_context_breaks_on_comma_and_rewinds_alphabetics() {
        // In an array the comma is the item separator, not a number char:
        // the run ends on it, cursor parked on the comma.
        let mut p = Parser::new("1,2", false, None);
        p.ctx_push(Ctx::Array);
        assert_eq!(p.parse_number(), Ok(Value::Int(1)));
        assert_eq!(p.index, 1, "the comma is back under the cursor");
        // An alphabetic tail rewinds to the run's START and reparses as a
        // string, the consumed-but-unpushed underscores included.
        let mut p = Parser::new("12_abc", false, None);
        p.ctx_push(Ctx::ObjectValue);
        assert_eq!(p.parse_number(), Ok(s("12_abc")));
    }

    #[test]
    fn parse_number_edge_cases() {
        // test_parse_number.py::test_parse_number_edge_cases
        assert_eq!(
            parse_ok(r#" - { "test_key": ["test_value", "test_value2"] }"#),
            obj(&[(
                "test_key",
                Value::Array(vec![s("test_value"), s("test_value2")])
            )])
        );
        assert_eq!(parse_ok(r#"{"key": 1/3}"#), obj(&[("key", s("1/3"))]));
        assert_eq!(
            parse_ok(r#"{"key": .25}"#),
            obj(&[("key", Value::Float(0.25))])
        );
        assert_eq!(
            parse_ok(r#"{"here": "now", "key": 1/3, "foo": "bar"}"#),
            obj(&[("here", s("now")), ("key", s("1/3")), ("foo", s("bar"))])
        );
        assert_eq!(
            parse_ok(r#"{"key": 12345/67890}"#),
            obj(&[("key", s("12345/67890"))])
        );
        assert_eq!(
            parse_ok("[105,12"),
            Value::Array(vec![Value::Int(105), Value::Int(12)])
        );
        assert_eq!(parse_ok(r#"{"key", 105,12,"#), obj(&[("key", s("105,12"))]));
        assert_eq!(
            parse_ok(r#"{"key": 1/3, "foo": "bar"}"#),
            obj(&[("key", s("1/3")), ("foo", s("bar"))])
        );
        assert_eq!(parse_ok(r#"{"key": 10-20}"#), obj(&[("key", s("10-20"))]));
        assert_eq!(parse_ok(r#"{"key": 1.1.1}"#), obj(&[("key", s("1.1.1"))]));
        assert_eq!(parse_ok("[- "), Value::Array(vec![]));
        assert_eq!(
            parse_ok(r#"{"key": 1. }"#),
            obj(&[("key", Value::Float(1.0))])
        );
        assert_eq!(
            parse_ok(r#"{"key": 1e10 }"#),
            obj(&[("key", Value::Float(1e10))])
        );
        assert_eq!(parse_ok(r#"{"key": 1e }"#), obj(&[("key", Value::Int(1))]));
        assert_eq!(
            parse_ok(r#"{"key": 1notanumber }"#),
            obj(&[("key", s("1notanumber"))])
        );
        assert_eq!(
            parse_ok(r#"{"rowId": 57eeeeb1-450b-482c-81b9-4be77e95dee2}"#),
            obj(&[("rowId", s("57eeeeb1-450b-482c-81b9-4be77e95dee2"))])
        );
        assert_eq!(
            parse_ok(r#"[1, 2notanumber]"#),
            Value::Array(vec![Value::Int(1), s("2notanumber")])
        );
    }

    #[test]
    fn missing_opening_object_brace_recovery() {
        // json_parser.py::_try_parse_missing_opening_object: a top-level
        // object missing its opening `{` recovers when a single `{`
        // insertion makes the whole input strict-valid.
        assert_eq!(parse_ok(r#""": 0}"#), obj(&[("", Value::Int(0))]));
        assert_eq!(parse_ok(r#""a": 0}"#), obj(&[("a", Value::Int(0))]));
        assert_eq!(
            parse_ok(r#""a": 1, "b": 2}"#),
            obj(&[("a", Value::Int(1)), ("b", Value::Int(2))])
        );
        assert_eq!(
            parse_ok(r#""": [1, {"b": 2}]}"#),
            obj(&[(
                "",
                Value::Array(vec![Value::Int(1), obj(&[("b", Value::Int(2))])])
            )])
        );
        // Whitespace-only prefixes and tails are fine.
        assert_eq!(parse_ok("  \t\"a\": 0}\n"), obj(&[("a", Value::Int(0))]));
        // Non-matching shapes fall through to ordinary repair (everything
        // at the top level is discarded as prose).
        assert_eq!(parse_ok(r#""a": 0"#), s("")); // no closing brace
        assert_eq!(parse_ok(r#"prefix "a": 0}"#), s("")); // prose before the quote
        assert_eq!(parse_ok(r#""a": 1,}"#), s("")); // `{` insertion insufficient
        assert_eq!(parse_ok(r#"'a': 0}"#), s("")); // single quotes not strict-valid after `{`
    }

    #[test]
    fn missing_opening_brace_strict_mode_raises_only_when_insertion_suffices() {
        let mut p = Parser::new(r#""a": 0}"#, true, None);
        assert_eq!(
            p.parse(),
            Err("Missing opening object brace in strict mode.".into())
        );
        // Insufficient insertion: strict mode does not raise.
        let mut p = Parser::new(r#""a": 1,}"#, true, None);
        assert_eq!(p.parse(), Ok(s("")));
    }

    #[test]
    fn missing_opening_brace_probe_aborts_when_deadline_already_expired() {
        let expired = std::time::Instant::now() - std::time::Duration::from_millis(10);
        for (raw, strict) in [
            (r#""a": 0}"#, false),
            (r#""a": 1,}"#, false),
            (r#""a": 0}"#, true),
            (r#""a": 1,}"#, true),
        ] {
            let mut p = Parser::new(raw, strict, None);
            p.set_deadline(expired, 1.0);
            let err = p
                .parse()
                .expect_err("already-expired deadline must abort before probing");
            assert!(
                err.starts_with(DEADLINE_TAG),
                "expected deadline abort for {raw:?} (strict={strict}), got: {err:?}"
            );
        }
    }

    #[test]
    fn missing_opening_brace_probe_aborts_mid_scan_when_deadline_expires() {
        let mut raw = String::from(r#""a": ["#);
        for _ in 0..200_000 {
            raw.push_str("0,");
        }
        raw.push_str("0]}");
        let mut p = Parser::new(&raw, false, None);
        // Zero budget (Duration::ZERO) guarantees expiry on the first clock
        // check without racing CPU speed; mid-scan expiry inside
        // validate_strict_object_body / loads_strict_object_body is also
        // pinned deterministically in strict.rs.
        p.set_deadline(std::time::Instant::now(), 0.0);
        let err = p
            .parse()
            .expect_err("expired deadline inside missing-opening-brace probe must abort");
        assert!(
            err.starts_with(DEADLINE_TAG),
            "expected deadline abort, got: {err:?}"
        );
    }

    #[test]
    fn parse_comment_cases() {
        // test_parse_comment.py::test_parse_comment
        assert_eq!(parse_ok("/"), s(""));
        assert_eq!(
            parse_ok(r#"/* comment */ {"key": "value"}"#),
            obj(&[("key", s("value"))])
        );
        // A // line comment with no newline swallows the rest of the line,
        // closing braces included.
        assert_eq!(
            parse_ok(r#"{ "key": { "key2": "value2" // comment }, "key3": "value3" }"#),
            obj(&[("key", obj(&[("key2", s("value2"))]))])
        );
        assert_eq!(
            parse_ok("{ \"key\": { \"key2\": \"value2\" // comment\n}, \"key3\": \"value3\" }"),
            obj(&[
                ("key", obj(&[("key2", s("value2"))])),
                ("key3", s("value3")),
            ])
        );
        assert_eq!(
            parse_ok(r#"{ "key": { "key2": "value2" # comment }, "key3": "value3" }"#),
            obj(&[
                ("key", obj(&[("key2", s("value2"))])),
                ("key3", s("value3")),
            ])
        );
        assert_eq!(
            parse_ok(r#"{ "key": { "key2": "value2" /* comment */ }, "key3": "value3" }"#),
            obj(&[
                ("key", obj(&[("key2", s("value2"))])),
                ("key3", s("value3")),
            ])
        );
        assert_eq!(
            parse_ok(r#"[ "value", /* comment */ "value2" ]"#),
            Value::Array(vec![s("value"), s("value2")])
        );
        // An unclosed block comment at end-of-input is consumed silently.
        assert_eq!(
            parse_ok(r#"{ "key": "value" /* comment"#),
            obj(&[("key", s("value"))])
        );
    }

    #[test]
    fn line_comment_brackets_do_not_trigger_empty_object_array_fallback() {
        // test_parse_comment.py::test_line_comment_brackets_do_not_trigger_empty_object_array_fallback
        // (log-text assertions skipped: logs are not ported)
        assert_eq!(parse_ok("{\n// comment ]\n}"), obj(&[]));
    }

    #[test]
    fn block_comment_brackets_do_not_trigger_empty_object_array_fallback() {
        // test_parse_comment.py::test_block_comment_brackets_do_not_trigger_empty_object_array_fallback
        // (log-text assertions skipped: logs are not ported)
        assert_eq!(parse_ok("{/* comment ] */}"), obj(&[]));
    }

    #[test]
    fn line_comment_brackets_do_not_close_array_items() {
        // test_parse_comment.py::test_line_comment_brackets_do_not_close_array_items
        let raw = r#"
    {
        "Changes": [
            //object a
            {
                "Action": "1"
            },
            //object b ]
            {
                "Action": "2"
            },
            //object c ]
            {
                "Action": "3"
            }
        ]
    }
    "#;
        assert_eq!(
            parse_ok(raw),
            obj(&[(
                "Changes",
                Value::Array(vec![
                    obj(&[("Action", s("1"))]),
                    obj(&[("Action", s("2"))]),
                    obj(&[("Action", s("3"))]),
                ])
            )])
        );
    }

    #[test]
    fn many_top_level_comments_parse_linearly() {
        // test_parse_comment.py::test_parse_many_top_level_comments_without_recursion_error
        // (log-text assertions skipped: logs are not ported): the comment
        // loop is iterative and re-enters parse_json once, so 600 leading
        // comments cost 600 loop iterations, not 600 stack frames.
        let raw = format!("{}{}", "# comment\n".repeat(600), r#"{"key": "value"}"#);
        assert_eq!(parse_ok(&raw), obj(&[("key", s("value"))]));
    }

    #[test]
    fn multiple_jsons() {
        // test_json_repair.py::test_multiple_jsons
        assert_eq!(parse_ok("[]{}"), Value::Array(vec![]));
        assert_eq!(
            parse_ok(r#"[]{"key":"value"}"#),
            obj(&[("key", s("value"))])
        );
        assert_eq!(
            parse_ok(r#"{"key":"value"}[1,2,3,True]"#),
            Value::Array(vec![
                obj(&[("key", s("value"))]),
                Value::Array(vec![
                    Value::Int(1),
                    Value::Int(2),
                    Value::Int(3),
                    Value::Bool(true),
                ]),
            ])
        );
        assert_eq!(
            parse_ok(r#"{"key":"value"}, {"key":"value_after"}"#),
            Value::Array(vec![
                obj(&[("key", s("value"))]),
                obj(&[("key", s("value_after"))]),
            ])
        );
        assert_eq!(
            parse_ok(r#"lorem ```json {"key":"value"} ``` ipsum ```json [1,2,3,True] ``` 42"#),
            Value::Array(vec![
                obj(&[("key", s("value"))]),
                Value::Array(vec![
                    Value::Int(1),
                    Value::Int(2),
                    Value::Int(3),
                    Value::Bool(true),
                ]),
            ])
        );
        // The second array is the same object shape as the first: an
        // update, so the newest replaces it and the list unwraps.
        assert_eq!(
            parse_ok(r#"[{"key":"value"}][{"key":"value_after"}]"#),
            Value::Array(vec![obj(&[("key", s("value_after"))])])
        );
    }

    #[test]
    fn top_level_separator_detects_pending_comma() {
        // test_json_repair.py::test_top_level_separator_detects_pending_comma
        let p = Parser::new(r#" , {"key": "value"}"#, false, None);
        assert!(p.next_top_level_value_is_comma_separated());
    }

    #[test]
    fn initial_container_trailing_content_rejects_mismatched_delimiters() {
        // test_json_repair.py::test_initial_container_trailing_content_rejects_mismatched_delimiters
        let p = Parser::new("{]", false, None);
        assert!(!p.initial_container_has_non_comma_trailing_content());
    }

    #[test]
    fn deep_nesting_raises_the_normalized_recursion_error() {
        // test_json_repair.py::test_repair_json_normalizes_real_parser_recursion_error,
        // pinned at fixed depth 500 (upstream probes for its runtime's
        // RecursionError threshold; tors raises at MAX_NESTING)
        let payload = format!("{}1{}", "{a: [".repeat(500), "]}".repeat(500));
        assert_eq!(
            Parser::new(&payload, false, None).parse(),
            Err("Input nesting exceeds the supported parser recursion depth.".to_string())
        );
    }

    #[test]
    fn garbage_separated_comment_runs_raise_instead_of_overflowing_the_stack() {
        // '/x' chains parse_json ↔ parse_comment without unwinding: 2
        // frames per 2 chars, unbounded in a naive port. Upstream's
        // RecursionError (→ ValueError) fires near 500 pairs; tors
        // normalizes at MAX_NESTING. Sizes chosen well past the crash
        // threshold a build without the guard would hit (~11k pairs).
        // ('/ ' does not belong here: whitespace-separated runs are
        // absorbed by parse_comment's own loop and never recurse.)
        for pattern in ["/x", "/*", "a/"] {
            let payload = pattern.repeat(12_000);
            assert_eq!(
                Parser::new(&payload, false, None).parse(),
                Err("Input nesting exceeds the supported parser recursion depth.".to_string())
            );
        }
    }

    #[test]
    fn strict_mode_rejects_multiple_top_level_elements() {
        // tors-native pin for json_parser.py's strict raise inside
        // _parse_top_level (upstream exercises it via test_strict_mode.py)
        assert_eq!(
            Parser::new(r#"{"a": 1}{"b": 2}"#, true, None).parse(),
            Err("Multiple top-level JSON elements found in strict mode.".to_string())
        );
    }

    /// A parser whose budget is armed at zero WITHOUT the forced first check
    /// `set_deadline` performs: the decade-sampled checks then stay quiet until
    /// the 256th call, so a passing case proves the loop itself read the
    /// clock rather than the dispatch check having done it up front.
    fn parser_with_silently_expired_budget(raw: &str) -> Parser<'_> {
        let parser = Parser::new(raw, false, None);
        parser.deadline.set(std::time::Instant::now(), 0.0);
        parser
    }

    #[test]
    fn a_number_run_aborts_when_the_budget_expires_mid_scan() {
        // One dispatch turn, one O(n) run inside it: only the run's own
        // chunked checks can observe the expiry (without them the parse
        // returns Ok, the whole document having finished first).
        let raw = format!("{{\"k\": {}}}", "1".repeat(200_000));
        let err = parser_with_silently_expired_budget(&raw)
            .parse()
            .expect_err("an expired budget mid number run must abort");
        assert!(
            err.starts_with(DEADLINE_TAG),
            "expected deadline abort, got: {err:?}"
        );
    }

    #[test]
    fn comment_runs_abort_when_the_budget_expires_mid_scan() {
        // The three comment shapes (`#`, `//`, `/*`): the comment scan is the
        // only O(n) work in this dispatch turn, so its own checks must catch
        // the expiry.
        for opener in ["#", "//", "/*"] {
            let mut raw = String::from("{\"k\": 1 ");
            raw.push_str(opener);
            raw.push_str(&"y".repeat(200_000));
            let err = parser_with_silently_expired_budget(&raw)
                .parse()
                .expect_err("an expired budget mid comment must abort");
            assert!(
                err.starts_with(DEADLINE_TAG),
                "expected deadline abort for {opener:?}, got: {err:?}"
            );
        }
    }

    #[test]
    fn whitespace_run_aborts_when_the_budget_expires_mid_scan() {
        let raw = format!(r#"{{"a":{}1}}"#, " ".repeat(200_000));
        let mut parser = parser_with_silently_expired_budget(&raw);
        parser.index = 6;
        let err = parser
            .skip_whitespaces()
            .expect_err("an expired budget mid whitespace run must abort");
        assert!(
            err.starts_with(DEADLINE_TAG),
            "expected deadline abort, got: {err:?}"
        );
        assert!(
            parser.index < raw.len() - 1,
            "the scan reached its end before observing the deadline"
        );
    }

    #[test]
    fn whitespace_runs_report_their_traversed_distance() {
        // Both whitespace scans report their traversed distance so the next
        // check reads the clock (`note_scan_distance`). Proven through the
        // test-only running total.
        let raw = format!(r#"{{"a":{}1}}"#, " ".repeat(4096));
        let mut parser = Parser::new(&raw, false, None);
        parser.index = 6;
        parser.skip_whitespaces().unwrap();
        assert!(
            parser.scan_distance() >= DEADLINE_FORCE_SCAN_CHARS,
            "skip_whitespaces reported {} of 4096 traversed chars",
            parser.scan_distance()
        );

        let leading = format!("{}{{", " ".repeat(4096));
        let parser = Parser::new(&leading, false, None);
        assert_eq!(
            parser.scroll_whitespaces(0),
            4096,
            "scroll must still report the run's extent"
        );
        assert!(
            parser.scan_distance() >= DEADLINE_FORCE_SCAN_CHARS,
            "scroll_whitespaces reported {} of 4096 traversed chars",
            parser.scan_distance()
        );
    }
}
