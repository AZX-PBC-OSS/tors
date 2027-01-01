//! Memo and frame state for the scrub scanners: quote-closer and anchor scan
//! memo tables, bracket tracking, wrapper line indexing, and conninfo line
//! views.

use std::collections::BTreeMap;
use std::ops::{Deref, DerefMut};

use super::lexical::QuoteFrame;
use super::rules::PreservedAnchors;

/// How a delimiter-driven header frame's bare value is bounded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BareFrameKind {
    /// `:` delimiter (`Authorization: ...`, `x-api-key: ...`).
    Colon,
    /// `=` delimiter not immediately preceded by `?`/`&`, or a quoted key
    /// (`api_key=k1`, `x_api_key=k1, k2 status=200`).
    FlattenedEq,
    /// Unquoted name immediately preceded by `?` or `&` with an `=` delimiter
    /// (`?api_key=...`, `&x-api-key=...`, `?authorization=...`).
    UriQuery,
}

impl BareFrameKind {
    pub(super) fn stops_at_query_amp(self) -> bool {
        matches!(self, Self::FlattenedEq | Self::UriQuery)
    }

    pub(super) fn stops_at_whitespace(self) -> bool {
        matches!(self, Self::UriQuery)
    }

    pub(super) fn from_query_field(query_field: bool) -> Self {
        if query_field {
            Self::FlattenedEq
        } else {
            Self::Colon
        }
    }
}

/// The byte-boundary kind of the frame one delimiter opens.
pub(super) fn bare_frame_kind_at(
    bytes: &[u8],
    name_start: usize,
    delimiter: usize,
    key_had_closing_quote: bool,
) -> BareFrameKind {
    if bytes.get(delimiter) != Some(&b'=') {
        return BareFrameKind::Colon;
    }
    if !key_had_closing_quote && name_start > 0 && matches!(bytes[name_start - 1], b'?' | b'&') {
        return BareFrameKind::UriQuery;
    }
    BareFrameKind::FlattenedEq
}

/// The value frame a header's value sits in: opened by a plain quote, an
/// escaped quote, the quote that wraps the whole header before its name, or
/// nothing at all.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum AuthValueFrame {
    /// Value opened by a literal `"` or `'` after the separator.
    Quoted(u8),
    /// Value opened by an escaped `\"` or `\'` after the separator (the
    /// repr-escaped JSON spelling).
    EscapedQuoted(u8),
    /// Value opened by a double-escaped `\\"` or `\\'` after the separator
    /// (a credential inside a repr-escaped JSON string).
    DoubleEscapedQuoted(u8),
    /// Whole header wrapped in `'` or `"` (`curl -H 'Authorization: ...'`).
    WrapperQuoted(u8),
    /// Bare header value, bounded by its delimiter kind and whether the header
    /// name itself was quoted.
    Bare {
        kind: BareFrameKind,
        key_quoted: bool,
    },
}

#[derive(Clone, Copy)]
pub(super) enum CookieValueFrame {
    /// Value opened by a literal `"` or `'` after `:`.
    Quoted(u8),
    /// Value opened by an escaped `\"` or `\'` after `:`.
    EscapedQuoted(u8),
    /// Whole header wrapped in `'` or `"` (e.g. `curl -H 'Cookie: ...'` or
    /// `Error('Cookie: ...')`).
    WrapperQuoted(u8),
    /// Bare HTTP header value running to EOL, an escaped newline, or an
    /// enclosing JSON/Python-repr closing quote followed (with optional
    /// horizontal spaces/tabs) by `,`, `}`, `]`, or a real newline.
    Bare,
}

#[derive(Clone, Copy)]
pub(super) enum OAuthValueFrame {
    Unquoted,
    Quoted(u8),
    EscapedQuoted(u8),
    DoubleEscapedQuoted(u8),
    EscapedWrapperQuoted(u8),
}

/// The quote a value frame is opened by, or `None` for [`AuthValueFrame::Bare`]
/// (which has no closer).
pub(super) fn auth_frame_quote(frame: AuthValueFrame) -> Option<u8> {
    match frame {
        AuthValueFrame::Quoted(quote)
        | AuthValueFrame::EscapedQuoted(quote)
        | AuthValueFrame::DoubleEscapedQuoted(quote)
        | AuthValueFrame::WrapperQuoted(quote) => Some(quote),
        AuthValueFrame::Bare { .. } => None,
    }
}

/// The byte length of a frame's closer marker: three for a double-escaped
/// `\\"`/`\\'`, two for an escaped `\"`/`\'`, one for a plain `"`/`'`.
pub(super) fn auth_frame_closer_len(frame: AuthValueFrame) -> usize {
    match frame {
        AuthValueFrame::DoubleEscapedQuoted(_) => 3,
        AuthValueFrame::EscapedQuoted(_) => 2,
        AuthValueFrame::Quoted(_)
        | AuthValueFrame::WrapperQuoted(_)
        | AuthValueFrame::Bare { .. } => 1,
    }
}

/// Outcome of scanning forward from `start` for a quoted frame's closer on the
/// current line.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum AuthQuoteCloser {
    /// Found the frame's closing quote (or `\"`/`\'` for escaped frames) at
    /// this byte offset.
    Closed(usize),
    /// Reached `\r`, `\n`, or EOF at this byte offset without closing.
    UnclosedAtEol(usize),
    /// Encountered an unescaped matching quote inside an `EscapedQuoted` frame
    /// at this byte offset (malformed; fails closed to EOL only when masking).
    MalformedAt(usize),
}

/// How a quote at the end of an even backslash run is interpreted inside a
/// plain-quote outer container or a nested escaped frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PlainQuoteDecision {
    /// The quote closes the container or frame.
    Close,
    /// The quote may be a safe closer only if no later plain quote appears.
    DeferSafe,
    /// The quote is credential content.
    Content,
}

/// Cached forward search for the next plain (zero-backslash) quote on a line,
/// used to decide whether a deferred even-run quote is inner content.
#[derive(Clone, Copy, Default)]
pub(super) struct NextPlainQuoteMemo {
    pub(super) valid: bool,
    pub(super) scan_from: usize,
    pub(super) scanned_end: usize,
    pub(super) found: Option<usize>,
}

/// One cached forward closer scan for a quote-frame kind, valid for query
/// positions in `scan_from..scanned_to` under the same `query_field` and memo
/// scan context.
#[derive(Clone, Copy, Default)]
pub(super) struct QuoteCloserSlot {
    pub(super) valid: bool,
    pub(super) query_field: bool,
    pub(super) context: u8,
    pub(super) scan_from: usize,
    pub(super) scanned_to: usize,
    pub(super) closer: Option<usize>,
}

/// One validated (or invalid) same-arity wrapper array tail interval.
#[derive(Clone, Copy, Default)]
pub(super) struct WrapperArrayTailSlot {
    pub(super) valid: bool,
    pub(super) quote: u8,
    pub(super) arity: usize,
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) complete: bool,
}

/// Monotonic per-line watermark memo for [`find_auth_quote_closer`] across the
/// four quote-frame shapes (`Plain('"')`, `Plain('\'')`, `Escaped('"')`,
/// `Escaped('\'')`).
///
/// Each slot caches one forward scan of that frame kind on the current line.
/// Callers query positions immediately after an opening quote preceded by `:`
/// or horizontal whitespace (never a backslash), so any query inside
/// `scan_from..scanned_to` shares the exact same outcome without rescanning
/// and every byte of the line is scanned at most once per frame kind.
#[derive(Clone, Copy, Default)]
pub(super) struct QuoteCloserMemo {
    pub(super) slots: [QuoteCloserSlot; 4],
    /// Per-quote cache for the next plain quote before EOL.
    pub(super) next_plain_quote: [NextPlainQuoteMemo; 2],
    /// Recently validated same-arity wrapper array tails, keyed by quote and
    /// arity. A successful tail covers every later value start in its range;
    /// a failed tail rejects the positions up to its failure offset.
    pub(super) wrapper_array_tails: [WrapperArrayTailSlot; 4],
    pub(super) wrapper_array_tail_next: u8,
    /// Recently validated same-arity wrapper object member tails, with the
    /// same start/end interval reuse as the array-tail cache.
    pub(super) wrapper_object_tails: [WrapperArrayTailSlot; 4],
    pub(super) wrapper_object_tail_next: u8,
    /// True while validating the value of a following sibling key, so the
    /// nested scan treats comma-plus-key suffixes as key presence rather than
    /// recursing into another full key-value validation.
    pub(super) in_following_key_lookahead: bool,
    /// True while validating one object member's value, so a comma suffix must
    /// open the next quoted key rather than an arbitrary JSON sibling.
    pub(super) object_value_tail_only: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BracketKind {
    Paren,
    Square,
    Curly,
    Angle,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OpenerState {
    Clean,
    AfterClosedItem,
    Dirty,
}

/// One persistent bracket-stack entry: the empty sentinel, a quote barrier, or
/// a bracket opener with its clean state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BracketEntry {
    Empty,
    Quote,
    Opener(BracketKind, OpenerState),
}

pub(super) fn bracket_opener_kind(b: u8) -> BracketKind {
    match b {
        b'(' => BracketKind::Paren,
        b'[' => BracketKind::Square,
        b'{' => BracketKind::Curly,
        _ => BracketKind::Angle,
    }
}

pub(super) fn bracket_closer_kind(b: u8) -> Option<BracketKind> {
    match b {
        b')' => Some(BracketKind::Paren),
        b']' => Some(BracketKind::Square),
        b'}' => Some(BracketKind::Curly),
        b'>' => Some(BracketKind::Angle),
        _ => None,
    }
}

/// One persistent parent-pointer node in the bracket stack. Snapshots never
/// mutate existing nodes, so a saved top index stays valid for every later
/// query regardless of lookup order.
#[derive(Clone, Copy)]
pub(super) struct BracketNode {
    pub(super) parent: u32,
    pub(super) entry: BracketEntry,
}

const _: () = assert!(std::mem::size_of::<BracketNode>() == 8);

/// Self-validating cursor over one line's persistent bracket stack. `node` is
/// the persistent node index, or `u32::MAX` for the allocation-free direct-scan
/// path used by lines at or above `u32::MAX` bytes. `popped` counts matched
/// closers so a cross-line rebuild can replay the same parent hops.
#[derive(Clone, Copy)]
pub(super) struct BracketCursor {
    pub(super) line_start: usize,
    pub(super) node: u32,
    pub(super) popped: usize,
}

/// Lazy persistent-snapshot bracket index for the queried line. `tops[i]` is
/// the stack top immediately before byte `i` of the active line, recorded
/// incrementally only through the furthest queried offset; `nodes` is
/// append-only with `nodes[0]` the empty sentinel. Construction happens once
/// per queried line and only when an initial frame-punctuation run encounters
/// a bracket closer, so ordinary paths allocate nothing and a header near the
/// start of a long line indexes only its queried prefix. Buffers are reused
/// across line rebuilds, and a line at or above `u32::MAX` bytes falls back to
/// an allocation-free bounded direct scan that fails closed past its fixed
/// stack capacity.
#[derive(Default)]
pub(super) struct LineBracketTracker {
    pub(super) line_range: Option<(usize, usize)>,
    pub(super) state: BracketScanState,
    pub(super) tops: Vec<u32>,
    pub(super) nodes: Vec<BracketNode>,
}

pub(super) trait BracketStore {
    fn top_entry(&self, cur: u32) -> BracketEntry;
    fn parent_of(&self, cur: u32) -> u32;
    fn push(&mut self, parent: u32, entry: BracketEntry) -> Option<u32>;
    fn replace_top(&mut self, cur: u32, entry: BracketEntry) -> Option<u32>;
    fn record_top(&mut self, cur: u32);
}

pub(super) struct PersistentBracketStore<'a> {
    pub(super) tops: &'a mut Vec<u32>,
    pub(super) nodes: &'a mut Vec<BracketNode>,
}

impl BracketStore for PersistentBracketStore<'_> {
    fn top_entry(&self, cur: u32) -> BracketEntry {
        self.nodes
            .get(cur as usize)
            .map_or(BracketEntry::Empty, |node| node.entry)
    }

    fn parent_of(&self, cur: u32) -> u32 {
        self.nodes.get(cur as usize).map_or(0, |node| node.parent)
    }

    fn push(&mut self, parent: u32, entry: BracketEntry) -> Option<u32> {
        let index = u32::try_from(self.nodes.len()).ok()?;
        self.nodes.push(BracketNode { parent, entry });
        Some(index)
    }

    fn replace_top(&mut self, cur: u32, entry: BracketEntry) -> Option<u32> {
        let parent = self.nodes.get(cur as usize)?.parent;
        self.push(parent, entry)
    }

    fn record_top(&mut self, cur: u32) {
        self.tops.push(cur);
    }
}

pub(super) const DIRECT_BRACKET_STACK_CAPACITY: usize = 64;

pub(super) struct DirectBracketStore {
    pub(super) stack: [BracketEntry; DIRECT_BRACKET_STACK_CAPACITY],
}

impl Default for DirectBracketStore {
    fn default() -> Self {
        Self {
            stack: [BracketEntry::Empty; DIRECT_BRACKET_STACK_CAPACITY],
        }
    }
}

impl BracketStore for DirectBracketStore {
    fn top_entry(&self, cur: u32) -> BracketEntry {
        self.stack
            .get(cur as usize)
            .copied()
            .unwrap_or(BracketEntry::Empty)
    }

    fn parent_of(&self, cur: u32) -> u32 {
        cur.saturating_sub(1)
    }

    fn push(&mut self, parent: u32, entry: BracketEntry) -> Option<u32> {
        let index = parent.checked_add(1)? as usize;
        let slot = self.stack.get_mut(index)?;
        *slot = entry;
        Some(index as u32)
    }

    fn replace_top(&mut self, cur: u32, entry: BracketEntry) -> Option<u32> {
        let slot = self.stack.get_mut(cur as usize)?;
        *slot = entry;
        Some(cur)
    }

    fn record_top(&mut self, _cur: u32) {}
}

pub(super) fn bracket_dirty_top<S: BracketStore>(store: &mut S, cur_top: &mut u32) -> bool {
    if let BracketEntry::Opener(kind, state) = store.top_entry(*cur_top)
        && state != OpenerState::Dirty
    {
        let Some(next) =
            store.replace_top(*cur_top, BracketEntry::Opener(kind, OpenerState::Dirty))
        else {
            return false;
        };
        *cur_top = next;
    }
    true
}

pub(super) fn bracket_mark_after_closed_item<S: BracketStore>(
    store: &mut S,
    cur_top: &mut u32,
) -> bool {
    let next = match store.top_entry(*cur_top) {
        BracketEntry::Opener(kind, OpenerState::Clean) => {
            Some(BracketEntry::Opener(kind, OpenerState::AfterClosedItem))
        }
        BracketEntry::Opener(kind, OpenerState::AfterClosedItem) => {
            Some(BracketEntry::Opener(kind, OpenerState::Dirty))
        }
        BracketEntry::Empty | BracketEntry::Quote | BracketEntry::Opener(_, OpenerState::Dirty) => {
            None
        }
    };
    let Some(next) = next else {
        return true;
    };
    let Some(node) = store.replace_top(*cur_top, next) else {
        return false;
    };
    *cur_top = node;
    true
}

pub(super) fn bracket_rearm_clean<S: BracketStore>(store: &mut S, cur_top: &mut u32) -> bool {
    if let BracketEntry::Opener(kind, OpenerState::AfterClosedItem) = store.top_entry(*cur_top)
        && kind != BracketKind::Angle
    {
        let Some(next) =
            store.replace_top(*cur_top, BracketEntry::Opener(kind, OpenerState::Clean))
        else {
            return false;
        };
        *cur_top = next;
        true
    } else {
        bracket_dirty_top(store, cur_top)
    }
}

/// Persistent scan progress for one line so the bracket index can advance
/// only through the furthest queried offset. `offset` equals the number of
/// recorded snapshots, and `cur_top` is the stack top immediately after the
/// byte at `offset - 1`.
#[derive(Clone, Copy, Default)]
pub(super) struct BracketScanState {
    pub(super) offset: usize,
    pub(super) cur_top: u32,
    pub(super) outer_quote: Option<(u8, bool, u32)>,
    pub(super) inner_escaped_quote: Option<(u8, u32)>,
}

/// Drive the line-bracket state machine from `state.offset` until `target`
/// bytes are consumed or `bytes` ends. The persistent path records a snapshot
/// before every consumed byte and consumes a multi-byte token that begins
/// before `target` atomically; the direct overflow path ignores snapshots and
/// stops before a token straddling `target`, returning the pre-token stack so
/// the top at the limit matches the per-byte snapshot geometry.
pub(super) fn advance_bracket_scan<S: BracketStore>(
    store: &mut S,
    bytes: &[u8],
    state: &mut BracketScanState,
    target: usize,
    straddle_stops: bool,
) -> Option<u32> {
    macro_rules! emit {
        ($consumed:expr) => {{
            let consumed = $consumed;
            if state.offset + consumed > bytes.len()
                || (straddle_stops && state.offset + consumed > target)
            {
                return Some(state.cur_top);
            }
            for _ in 0..consumed {
                store.record_top(state.cur_top);
            }
            state.offset += consumed;
        }};
    }
    while state.offset < target && state.offset < bytes.len() {
        let i = state.offset;
        let b = bytes[i];
        if let Some((oq, escaped, o_node)) = state.outer_quote {
            if !escaped {
                if b == b'\\' {
                    if bytes.get(i + 1) == Some(&b'\\') {
                        emit!(2);
                        if !bracket_dirty_top(store, &mut state.cur_top) {
                            return None;
                        }
                        continue;
                    }
                    if bytes.get(i + 1) == Some(&oq) {
                        let apostrophe =
                            oq == b'\'' && i > 0 && bytes[i - 1].is_ascii_alphanumeric();
                        if let Some((iq, i_node)) = state.inner_escaped_quote
                            && iq == oq
                        {
                            emit!(2);
                            state.cur_top = store.parent_of(i_node);
                            state.inner_escaped_quote = None;
                            if !bracket_mark_after_closed_item(store, &mut state.cur_top) {
                                return None;
                            }
                            continue;
                        }
                        if state.inner_escaped_quote.is_none() && !apostrophe {
                            emit!(2);
                            let q_node = store.push(state.cur_top, BracketEntry::Quote)?;
                            state.cur_top = q_node;
                            state.inner_escaped_quote = Some((oq, q_node));
                            continue;
                        }
                        emit!(2);
                        if !bracket_dirty_top(store, &mut state.cur_top) {
                            return None;
                        }
                        continue;
                    }
                } else if b == oq {
                    emit!(1);
                    state.cur_top = store.parent_of(o_node);
                    state.outer_quote = None;
                    state.inner_escaped_quote = None;
                    if !bracket_mark_after_closed_item(store, &mut state.cur_top) {
                        return None;
                    }
                    continue;
                }
            } else if b == b'\\' {
                if bytes.get(i + 1) == Some(&b'\\') && bytes.get(i + 2) == Some(&oq) {
                    emit!(3);
                    if !bracket_dirty_top(store, &mut state.cur_top) {
                        return None;
                    }
                    continue;
                }
                if bytes.get(i + 1) == Some(&oq) {
                    emit!(2);
                    state.cur_top = store.parent_of(o_node);
                    state.outer_quote = None;
                    state.inner_escaped_quote = None;
                    if !bracket_mark_after_closed_item(store, &mut state.cur_top) {
                        return None;
                    }
                    continue;
                }
            }
        } else if b == b'\\' {
            if let Some(&q) = bytes.get(i + 1)
                && matches!(q, b'"' | b'\'')
            {
                let apostrophe = q == b'\'' && i > 0 && bytes[i - 1].is_ascii_alphanumeric();
                emit!(2);
                if apostrophe {
                    if !bracket_dirty_top(store, &mut state.cur_top) {
                        return None;
                    }
                } else {
                    let q_node = store.push(state.cur_top, BracketEntry::Quote)?;
                    state.cur_top = q_node;
                    state.outer_quote = Some((q, true, q_node));
                }
                continue;
            }
        } else if matches!(b, b'"' | b'\'') {
            let apostrophe = b == b'\'' && i > 0 && bytes[i - 1].is_ascii_alphanumeric();
            emit!(1);
            if apostrophe {
                if !bracket_dirty_top(store, &mut state.cur_top) {
                    return None;
                }
            } else {
                let q_node = store.push(state.cur_top, BracketEntry::Quote)?;
                state.cur_top = q_node;
                state.outer_quote = Some((b, false, q_node));
            }
            continue;
        }
        if matches!(b, b'(' | b'[' | b'{' | b'<') {
            let valid = i == 0
                || matches!(
                    bytes[i - 1],
                    b'\r'
                        | b'\n'
                        | b' '
                        | b'\t'
                        | b'='
                        | b':'
                        | b','
                        | b';'
                        | b'('
                        | b'['
                        | b'{'
                        | b'<'
                        | b'"'
                        | b'\''
                );
            emit!(1);
            if valid {
                let kind = bracket_opener_kind(b);
                let node = store.push(
                    state.cur_top,
                    BracketEntry::Opener(kind, OpenerState::Clean),
                )?;
                state.cur_top = node;
            } else if !bracket_dirty_top(store, &mut state.cur_top) {
                return None;
            }
            continue;
        }
        if let Some(kind) = bracket_closer_kind(b) {
            emit!(1);
            let matched = matches!(
                store.top_entry(state.cur_top),
                BracketEntry::Opener(open_kind, _) if open_kind == kind
            );
            if matched {
                state.cur_top = store.parent_of(state.cur_top);
                if !bracket_mark_after_closed_item(store, &mut state.cur_top) {
                    return None;
                }
            } else if !bracket_dirty_top(store, &mut state.cur_top) {
                return None;
            }
            continue;
        }
        if b == b',' {
            emit!(1);
            if !bracket_rearm_clean(store, &mut state.cur_top) {
                return None;
            }
            continue;
        }
        if matches!(b, b' ' | b'\t') {
            emit!(1);
            continue;
        }
        emit!(1);
        if !bracket_dirty_top(store, &mut state.cur_top) {
            return None;
        }
    }
    Some(state.cur_top)
}

pub(super) fn scan_bracket_line<S: BracketStore>(
    store: &mut S,
    bytes: &[u8],
    scan_limit: usize,
) -> Option<u32> {
    let mut state = BracketScanState::default();
    advance_bracket_scan(store, bytes, &mut state, scan_limit, true)
}

pub(super) fn bracket_line_bounds(bytes: &[u8], at: usize) -> (usize, usize) {
    let line_start = memchr::memrchr2(b'\r', b'\n', &bytes[..at]).map_or(0, |index| index + 1);
    let line_end =
        memchr::memchr2(b'\r', b'\n', &bytes[at..]).map_or(bytes.len(), |offset| at + offset);
    (line_start, line_end)
}

impl LineBracketTracker {
    pub(super) fn reset_line(&mut self, line_start: usize, line_end: usize) {
        self.line_range = Some((line_start, line_end));
        self.state = BracketScanState::default();
        self.tops.clear();
        self.nodes.clear();
        self.nodes.push(BracketNode {
            parent: 0,
            entry: BracketEntry::Empty,
        });
    }

    /// Ensure the active line is indexed through the byte at `frame_start`,
    /// extending the retained index only as far as that offset requires.
    pub(super) fn ensure_line(&mut self, text: &str, frame_start: usize) -> (usize, usize) {
        let bytes = text.as_bytes();
        let at = frame_start.min(bytes.len());
        let (line_start, line_end) = match self.line_range {
            Some((line_start, line_end)) if at >= line_start && at <= line_end => {
                (line_start, line_end)
            }
            _ => {
                let (line_start, line_end) = bracket_line_bounds(bytes, at);
                if line_end - line_start >= u32::MAX as usize {
                    self.line_range = Some((line_start, line_end));
                    self.state = BracketScanState::default();
                    self.tops.clear();
                    self.nodes.clear();
                    return (line_start, line_end);
                }
                self.reset_line(line_start, line_end);
                (line_start, line_end)
            }
        };
        let target = at - line_start;
        if self.state.offset < target {
            self.tops.reserve(target - self.tops.len());
            let mut store = PersistentBracketStore {
                tops: &mut self.tops,
                nodes: &mut self.nodes,
            };
            advance_bracket_scan(
                &mut store,
                &bytes[line_start..line_end],
                &mut self.state,
                target,
                false,
            )
            .expect("line below u32::MAX fits the persistent bracket index");
        }
        (line_start, line_end)
    }

    /// The persistent stack top immediately before the line-relative byte at
    /// `rel`; the active line must already be indexed through `rel`.
    pub(super) fn node_at(&self, rel: usize) -> u32 {
        if rel == self.state.offset {
            self.state.cur_top
        } else {
            self.tops[rel]
        }
    }

    pub(super) fn snapshot_at(&mut self, text: &str, frame_start: usize) -> BracketCursor {
        let bytes = text.as_bytes();
        let at = frame_start.min(bytes.len());
        let (line_start, line_end) = self.ensure_line(text, at);
        let node = if line_end - line_start >= u32::MAX as usize {
            u32::MAX
        } else {
            self.node_at(at - line_start)
        };
        BracketCursor {
            line_start,
            node,
            popped: 0,
        }
    }

    pub(super) fn direct_match_closer(
        &mut self,
        text: &str,
        frame_start: usize,
        cursor: &BracketCursor,
        closer: u8,
    ) -> bool {
        let Some(kind) = bracket_closer_kind(closer) else {
            return false;
        };
        let bytes = text.as_bytes();
        let (line_start, line_end) = self
            .line_range
            .unwrap_or_else(|| bracket_line_bounds(bytes, frame_start.min(bytes.len())));
        let line = &bytes[line_start..line_end];
        let limit = frame_start.min(line_end).saturating_sub(line_start);
        let mut store = DirectBracketStore::default();
        let Some(mut node) = scan_bracket_line(&mut store, line, limit) else {
            return false;
        };
        for _ in 0..cursor.popped {
            if node == 0 {
                return false;
            }
            node = store.parent_of(node);
        }
        matches!(
            store.top_entry(node),
            BracketEntry::Opener(open_kind, OpenerState::Clean) if open_kind == kind
        )
    }

    pub(super) fn match_closer(
        &mut self,
        text: &str,
        frame_start: usize,
        cursor: &mut BracketCursor,
        closer: u8,
    ) -> bool {
        let Some(kind) = bracket_closer_kind(closer) else {
            return false;
        };
        let at = frame_start.min(text.len());
        let needs_revalidation = !matches!(
            self.line_range,
            Some((line_start, line_end))
                if line_start == cursor.line_start && at >= line_start && at <= line_end
        );
        if needs_revalidation {
            let (line_start, line_end) = self.ensure_line(text, at);
            cursor.line_start = line_start;
            if line_end - line_start >= u32::MAX as usize {
                cursor.node = u32::MAX;
            } else {
                let mut node = self.node_at(at - line_start);
                for _ in 0..cursor.popped {
                    let Some(current) = self.nodes.get(node as usize) else {
                        return false;
                    };
                    node = current.parent;
                }
                cursor.node = node;
            }
        }
        if cursor.node == u32::MAX {
            let matched = self.direct_match_closer(text, frame_start, cursor, closer);
            if matched {
                cursor.popped += 1;
            }
            return matched;
        }
        let Some(cur) = self.nodes.get(cursor.node as usize) else {
            return false;
        };
        match cur.entry {
            BracketEntry::Opener(open_kind, OpenerState::Clean) if open_kind == kind => {
                cursor.node = cur.parent;
                cursor.popped += 1;
                true
            }
            _ => false,
        }
    }
}

/// Where a strict frame-run scan sits inside an auth value: at the initial
/// value boundary, or in the tail after a resolved (`***` or correlation)
/// prefix. Only the initial role applies the context-aware punctuation rules.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum StrictValueRole {
    Initial,
    AfterResolvedPrefix,
}

/// Context carried into the frame-run walk for context-aware initial values.
#[derive(Clone, Copy)]
pub(super) struct StrictFrameContext {
    pub(super) frame_start: usize,
    pub(super) role: StrictValueRole,
    pub(super) comma_blocks_eq: bool,
}

impl StrictFrameContext {
    pub(super) fn for_mode(
        frame_start: usize,
        role: StrictValueRole,
        comma_mode: StrictCommaMode,
    ) -> Self {
        Self {
            frame_start,
            role,
            comma_blocks_eq: matches!(comma_mode, StrictCommaMode::UnknownSchemeOwsList),
        }
    }

    pub(super) fn initial(frame_start: usize, comma_mode: StrictCommaMode) -> Self {
        Self::for_mode(frame_start, StrictValueRole::Initial, comma_mode)
    }
}

/// Where a value's bounding wrapper quote came from: an enclosing serializer
/// quote, a reclassified empty-wrapper closer that glues credential content,
/// or none. A value has at most one bounding wrapper, so the variants make
/// the conflicting both-set state unrepresentable.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum WrapperProvenance {
    None,
    Enclosing(QuoteFrame),
    Reclassified(QuoteFrame),
}

impl WrapperProvenance {
    pub(super) fn from_parts(
        reclassified: Option<QuoteFrame>,
        enclosing: Option<QuoteFrame>,
    ) -> Self {
        match (reclassified, enclosing) {
            (Some(quote), _) => Self::Reclassified(quote),
            (None, Some(quote)) => Self::Enclosing(quote),
            (None, None) => Self::None,
        }
    }

    pub(super) fn wrap(self) -> Option<QuoteFrame> {
        match self {
            Self::None => None,
            Self::Enclosing(quote) | Self::Reclassified(quote) => Some(quote),
        }
    }

    pub(super) fn or_enclosing(self, enclosing: Option<QuoteFrame>) -> Self {
        match self {
            Self::None => enclosing.map_or(Self::None, Self::Enclosing),
            other => other,
        }
    }
}

/// Immutable coordinates of one delimiter-driven header value, carried from
/// the lane frame parser into the owning value scanner so adjacent offsets and
/// wrapper provenance travel together.
#[derive(Clone, Copy)]
pub(super) struct HeaderValueSite {
    pub(super) value_start: usize,
    pub(super) raw_value_start: usize,
    pub(super) frame_start: usize,
    pub(super) frame: AuthValueFrame,
    pub(super) key_had_closing_quote: bool,
    pub(super) bare_kind: BareFrameKind,
    pub(super) wrapper: WrapperProvenance,
}

impl HeaderValueSite {
    pub(super) fn clamp_wrapper(&self) -> Option<QuoteFrame> {
        self.wrapper.wrap()
    }
}

/// Whether a whitespace-flanked `:: <status>` diagnostic ends the credential
/// span or stays inside it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum StatusTailMode {
    Consume,
    Stop,
}

/// Shared read-only scan state threaded through the strict value walkers and
/// frame-run scanner.
#[derive(Clone, Copy)]
pub(super) struct StrictScanContext {
    pub(super) bare_kind: BareFrameKind,
    pub(super) anchors: PreservedAnchors,
    pub(super) frame_start: usize,
    pub(super) role: StrictValueRole,
    pub(super) wrapper: WrapperProvenance,
    /// Tail guard the record and `&` exit checks reapply while walking the
    /// value, so a fail-closed scan cannot stop at a separator whose tail the
    /// resolving grammar would have rejected.
    pub(super) tail_guard_policy: TailGuardPolicy,
    /// Non-strict unknown-scheme lanes preserve a clean trailing status
    /// diagnostic; strict lanes consume it into the whole-value span.
    pub(super) status_tail: StatusTailMode,
}

impl StrictScanContext {
    pub(super) fn new(
        bare_kind: BareFrameKind,
        anchors: PreservedAnchors,
        frame_start: usize,
        role: StrictValueRole,
    ) -> Self {
        Self {
            bare_kind,
            anchors,
            frame_start,
            role,
            wrapper: WrapperProvenance::None,
            tail_guard_policy: TailGuardPolicy::None,
            status_tail: StatusTailMode::Consume,
        }
    }

    pub(super) fn plain(bare_kind: BareFrameKind, anchors: PreservedAnchors) -> Self {
        Self::new(bare_kind, anchors, 0, StrictValueRole::AfterResolvedPrefix)
    }

    pub(super) fn query_field(&self) -> bool {
        self.bare_kind.stops_at_query_amp()
    }

    /// The wrapper quote that bounds scans of this value, whether it came from
    /// a reclassified empty-wrapper closer or an enclosing serializer quote.
    pub(super) fn clamp_wrapper(&self) -> Option<QuoteFrame> {
        self.wrapper.wrap()
    }
}

/// One provably stateless unquoted OAuth owner span, reusable while a later
/// probe starts inside it under the exact same anchor context.
#[derive(Clone, Copy, Default)]
pub(super) struct UnquotedOAuthSpanMemo {
    pub(super) start: usize,
    pub(super) raw_end: usize,
    pub(super) context_key: u8,
    pub(super) delegable: bool,
}

pub(super) const INLINE_TAIL_SPLICE_POINTS: usize = 8;
pub(super) const STRICT_TAIL_BANK_WAYS: usize = 4;

/// One certified strict-tail loop-top position where a fresh tail walk may
/// splice into an equivalent cached suffix under the same fail-closed flag,
/// clean-tail watermark, and query-`&` prefix-delimiter state.
#[derive(Clone, Copy, Default)]
pub(super) struct TailSplicePoint {
    pub(super) pos: usize,
    pub(super) fail_closed: bool,
    pub(super) saw_query_amp_delim: bool,
    pub(super) clean_tail_until: usize,
}

/// Small inline strictly ascending position buffer; ordinary inputs stay
/// allocation-free and larger sets spill to a retained vector. Invariant: the
/// positions are strictly ascending (`prev.pos < next.pos`).
#[derive(Default)]
pub(super) struct InlineTailSplicePoints {
    pub(super) inline: [TailSplicePoint; INLINE_TAIL_SPLICE_POINTS],
    pub(super) len: usize,
    pub(super) spill: Vec<TailSplicePoint>,
}

impl InlineTailSplicePoints {
    pub(super) fn push(&mut self, point: TailSplicePoint) {
        if let Some(last) = self.last() {
            debug_assert!(last.pos < point.pos);
            if last.pos >= point.pos {
                return;
            }
        }
        if self.spill.is_empty() && self.len < INLINE_TAIL_SPLICE_POINTS {
            self.inline[self.len] = point;
            self.len += 1;
            return;
        }
        if self.spill.is_empty() {
            self.spill.extend_from_slice(&self.inline[..self.len]);
        }
        self.spill.push(point);
    }

    pub(super) fn last(&self) -> Option<TailSplicePoint> {
        if self.spill.is_empty() {
            (self.len > 0).then(|| self.inline[self.len - 1])
        } else {
            self.spill.last().copied()
        }
    }

    pub(super) fn contains(&self, probe: TailSplicePoint) -> bool {
        let points: &[TailSplicePoint] = if self.spill.is_empty() {
            &self.inline[..self.len]
        } else {
            &self.spill
        };
        let index = points.partition_point(|point| point.pos < probe.pos);
        index < points.len()
            && points[index].pos == probe.pos
            && points[index].fail_closed == probe.fail_closed
            && points[index].saw_query_amp_delim == probe.saw_query_amp_delim
            && points[index].clean_tail_until == probe.clean_tail_until
    }

    pub(super) fn is_empty(&self) -> bool {
        self.spill.is_empty() && self.len == 0
    }

    pub(super) fn clear(&mut self) {
        self.len = 0;
        self.spill.clear();
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct StrictValueTailKey {
    pub(super) comma_mode: StrictCommaMode,
    pub(super) bare_kind: BareFrameKind,
    pub(super) anchors: PreservedAnchors,
    pub(super) wrapper: Option<QuoteFrame>,
    pub(super) policy: TailGuardPolicy,
    pub(super) status_tail: StatusTailMode,
    pub(super) context_key: u8,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum StrictTailSlotKind {
    RecordTail,
    ListValue,
}

/// One certified strict-value tail scan suffix: the exact scan key, the
/// recorded `frame_start` when the walk ever read it, the returned endpoint
/// and clean-tail watermark, the last loop-top position that raised
/// `landing_quote_rejected`, and the certified splice points.
#[derive(Default)]
pub(super) struct StrictValueTailSlot {
    pub(super) key: Option<StrictValueTailKey>,
    pub(super) frame_start: Option<usize>,
    pub(super) scan_start: usize,
    pub(super) end: usize,
    pub(super) final_clean_tail_until: usize,
    pub(super) last_rejected_pos: Option<usize>,
    pub(super) points: InlineTailSplicePoints,
}

impl StrictValueTailSlot {
    pub(super) fn matches(
        &self,
        key: &StrictValueTailKey,
        scan_frame_start: usize,
        probe: TailSplicePoint,
    ) -> Option<(usize, usize, Option<usize>)> {
        (self.key == Some(*key)
            && self.frame_start.is_none_or(|fs| fs == scan_frame_start)
            && self.points.contains(probe))
        .then_some((
            self.end,
            self.final_clean_tail_until,
            self.last_rejected_pos,
        ))
    }
}

/// Stack-allocated anchor scan memo hoisted once per lane scan. It carries the
/// per-line quote-closer watermark, two interval slots (one per query-field
/// context) restricted to stateless unquoted OAuth spans, an exact
/// last-candidate cache keyed by anchor
/// context, a cold-path exact-position verdict map for multi-anchor chains
/// and multi-step handoff chains, two verified bare fail-closed record-suffix
/// ranges, a line-scoped bare-cookie tail cache (three
/// inline unencoded wrapper-quote slots plus lazily allocated, expiry-pruned
/// active encoded-frame slots, each holding a primary certified neutral-state
/// layer and bounded extra layers with ascending disjoint neutral ranges and
/// mid-scan state splicing), line-scoped strict record-tail and list-value
/// tail suffix banks (four inline slots per anchor-probe context covering colon
/// and equals fields, with stack-inline certified splice points carrying exact
/// landing-rejection and query-`&` prefix-state matching plus a conservative
/// frame-start guard), a shared two-slot verified prose-tail bank keyed by
/// anchor-probe context that records clean endpoints and negative-rejection
/// ranges, eight verified policy-free whitespace-tail slots keyed by
/// `(query_field, quote_closer_context)` that each retain an enclosing
/// verified range across interior misses, a nested legacy empty-header-chain
/// map,
/// and conninfo's line-scoped sibling-sequence verdict map. It also carries
/// `LineBracketTracker`'s line-scoped retained heap buffers, allocated lazily
/// when an initial frame-punctuation run encounters a bracket closer, plus the
/// conninfo line container memo: one cached structural view per escape arity
/// in `0..=8` seen on the current line (at most 9 `O(N)` builds per line, so
/// total work and retained memory stay `O(N)` with a fixed constant, and
/// deeper escapes fail closed); a single opener stays
/// in the inline slot without allocating, while multi-opener/nested lines
/// spill a retained opener-ordered table plus a closer-position segment tree
/// (`O(log K)` active-container lookup, never a closed-parent walk). It also
/// memoizes strict sibling-sequence verdicts across sibling starts in that
/// `BTreeMap`. The `BTreeMap`s allocate only for multi-hop chains, nested
/// legacy chains, and conninfo sibling-sequence validation on lines with
/// sibling continuations, so ordinary single-anchor inputs allocate nothing for
/// the memo. Clean no-edit fixed points allocate nothing on a rule-free
/// `Cow::Borrowed` path: standalone strict/API-key lanes, clean
/// `[?&]api_key=***`, `:: <status>` walks, active-owner cursor advances, and
/// unbracketed conninfo scans; plain bracketed conninfo lines allocate linearly
/// through `LineBracketTracker`, and companion strict+legacy scans keep strict
/// frames inline through eight frames and spill linearly above that.
#[derive(Default)]
pub(crate) struct AnchorScanMemo {
    pub(super) quote_closer: QuoteCloserMemo,
    /// True when the surrounding selection owns a legacy `auth_headers`
    /// companion lane that will mask a standalone legacy-scheme credential
    /// immediately after a strict known-scheme value.
    pub(super) legacy_auth_companion: bool,
    pub(super) brackets: LineBracketTracker,
    pub(super) unquoted_oauth_spans: [UnquotedOAuthSpanMemo; 2],
    pub(super) last_anchor: Option<(usize, u8, bool)>,
    /// Cached chain verdicts keyed by `(anchor_start, context_key)`.
    pub(super) anchor_verdicts: BTreeMap<(usize, u8), bool>,
    /// While probing one partial owner's own value span, treat any canonical
    /// anchor as a stopping boundary so the iterative multi-anchor chain owns
    /// the verdict instead of the probe scanning past it fail-closed.
    pub(super) anchor_probe_stop: bool,
    /// The non-empty-span boundary probe only needs to know that a following
    /// anchor has some credential, not its full fail-closed tail span; allow
    /// the whitespace walk to stop at a canonical anchor after a rejected
    /// landing so repeated anchor probes stay linear. Full owner probes keep
    /// the oracle's fail-closed scan through the anchor.
    pub(super) anchor_probe_boundary_stop: bool,
    /// Set when a guarded landing tail rejects an unclosed quote opener; a
    /// partial-owner scan that relies on that fail-closed extension is not a
    /// clean handoff anchor even when its span reaches the record end.
    pub(super) landing_quote_rejected: bool,
    /// Cached nested legacy empty-header-chain verdicts keyed by chain start.
    pub(super) legacy_empty_chain: BTreeMap<usize, bool>,
    /// Line-scoped plain wrapper quote intervals and validated encoded frames,
    /// built forward once per line so arbitrary-point wrapper queries stay
    /// logarithmic instead of rescanning from the line start.
    pub(super) cookie_wrapper_index: WrapperLineIndex,
    /// Mixed JSON/repr wrapper verdicts keyed by the plain outer opener.
    pub(super) cookie_plain_repr: Option<(usize, bool)>,
    /// Line-scoped conninfo views, built on demand per escape arity and reused
    /// across alternating arities on the same line. A single opener stays in
    /// the inline slot; multiple openers spill to the retained opener-ordered
    /// table plus a closer-position segment tree for `O(log K)` active lookup.
    pub(super) conninfo_line: ConninfoLineMemo,
    /// Serialized enclosing-wrapper escape arity keyed by the header frame
    /// start whose value sits inside it.
    pub(super) serialized_wrapper_arities: BTreeMap<usize, usize>,
    /// Shared two-slot verified prose-tail bank, one slot per anchor-probe
    /// context, so repeated landings inside the same verified prose suffix or
    /// verified rejection reuse it instead of rescanning.
    pub(super) prose_tail: [Option<ProseTailMemo>; 2],
    /// Cold-path multi-step handoff-chain verdicts keyed by
    /// `(loop_offset, context_key)`, shared across probes because each step
    /// depends on the text and the full probe/quote-closer context key.
    pub(super) handoff_tails: BTreeMap<(usize, u8), TailDecision>,
    /// Fail-closed bare-record suffixes, one verified range per query-`&`
    /// policy, reused across malformed parameter probes on the same line.
    pub(super) bare_fail_closed_tails: [Option<BareFailClosedTailMemo>; 2],
    /// A verified bare query-value separator scan, shared across probes so
    /// repeated headers on one folded line stop rescanning to the query end.
    pub(super) bare_query_value_tail: Option<BareQueryValueTailMemo>,
    /// Verified policy-free whitespace tails proven on one line, one direct-
    /// mapped slot per `(query_field, quote_closer_context)`, so repeated
    /// landings inside any of them reuse its endpoint instead of walking every
    /// following complete quoted chunk.
    pub(super) whitespace_tail: [Option<WhitespaceTailMemo>; 8],
    /// Line-scoped bare-cookie tail scans keyed by enclosing plain wrapper
    /// quote; three inline unencoded slots keep quote-free and ordinary
    /// no-edit lines allocation-free.
    pub(super) bare_cookie_plain_slots: [BareCookieTailSlot; 3],
    /// Bare-cookie tail scans inside active enclosing encoded frames, allocated
    /// lazily and pruned to active spans so nested frames coexist with the
    /// unencoded slots.
    pub(super) bare_cookie_encoded_slots: Vec<BareCookieTailSlot>,
    /// Line-scoped certified strict record-tail suffix scans, four inline
    /// slots per anchor-probe context.
    pub(super) strict_quoted_tail_slots: [[StrictValueTailSlot; STRICT_TAIL_BANK_WAYS]; 2],
    /// Line-scoped certified strict list-value suffix scans, four inline slots
    /// per anchor-probe context.
    pub(super) strict_value_tail_slots: [[StrictValueTailSlot; STRICT_TAIL_BANK_WAYS]; 2],
}

/// A verified fail-closed bare-record suffix `[scan_start, end)` for one
/// query-`&` policy. Positions inside skipped quote frames and backslash pairs
/// are excluded because their fresh scans can differ from the enclosing walk.
pub(super) struct BareFailClosedTailMemo {
    pub(super) scan_start: usize,
    pub(super) end: usize,
    pub(super) unsafe_starts: Vec<(usize, usize)>,
}

/// How a bare query-value separator scan stopped. A delimiter or fail-closed
/// quote verdict answers every query end for any certified start, while a
/// scan that merely reached its query end only certifies query ends at or
/// before that limit.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum BareQueryValueStop {
    /// An unquoted `&` or a JSON outer quote closer at this offset.
    Delimiter(usize),
    /// An unclosed or malformed quote opener ends the query at its own end.
    FailClosed,
    /// The scan reached the query end without a stop.
    ReachedLimit,
}

/// A verified bare query-value separator scan. Positions inside skipped quote
/// frames are excluded because their fresh scans can differ from the
/// enclosing walk.
pub(super) struct BareQueryValueTailMemo {
    pub(super) scan_start: usize,
    /// Exclusive upper bound of certified start positions.
    pub(super) certified_end: usize,
    pub(super) stop: BareQueryValueStop,
    pub(super) unsafe_starts: Vec<(usize, usize)>,
}

impl BareQueryValueTailMemo {
    pub(super) fn certifies(&self, start: usize, end: usize) -> bool {
        if start < self.scan_start || start >= self.certified_end {
            return false;
        }
        if self.stop == BareQueryValueStop::ReachedLimit && end > self.certified_end {
            return false;
        }
        let index = self
            .unsafe_starts
            .partition_point(|&(_, unsafe_end)| unsafe_end <= start);
        index >= self.unsafe_starts.len() || self.unsafe_starts[index].0 > start
    }
}

/// A verified clean prose tail `[scan_start, end)` or verified rejection at
/// `end` for one `(bare_kind, anchors, mode, context_key)` context. A clean
/// `end` is a line or boundary endpoint, so the range never crosses a line;
/// positions from the last opaque skip through the endpoint cannot contain
/// guarded content, an unchanged boundary, or a differently classified word,
/// so a later query in that range resolves to `end` without rescanning. A
/// rejected entry reuses its failure offset for any start up to that offset.
pub(super) struct ProseTailMemo {
    pub(super) bare_kind: BareFrameKind,
    pub(super) anchors: PreservedAnchors,
    pub(super) mode: TailSuffixMode,
    pub(super) context_key: u8,
    pub(super) scan_start: usize,
    /// Exclusive endpoint for a clean tail, or the inclusive failure offset
    /// for a rejected scan.
    pub(super) end: usize,
    pub(super) rejected: bool,
    /// Half-open `[start, end)` ranges of positions strictly inside an opaque
    /// skipped construct whose fresh scan could differ from the cached one.
    pub(super) unsafe_starts: Vec<(usize, usize)>,
}

/// A verified clean policy-free whitespace tail `[scan_start, clean_end)` in
/// one direct-mapped `(query_field, quote_closer_context)` slot; positions
/// inside skipped quoted chunks or status diagnostics are unsafe for reuse. An
/// enclosing verified range is kept across interior misses so the slot never
/// evicts a line-wide tail for a shorter interior landing.
pub(super) struct WhitespaceTailMemo {
    pub(super) scan_start: usize,
    pub(super) clean_end: usize,
    pub(super) unsafe_starts: InlineByteRanges,
}

/// One plain wrapper quote interval on a line. `closer == usize::MAX` marks an
/// interval still open at the scanned horizon.
#[derive(Clone, Copy)]
pub(super) struct PlainQuoteSpan {
    pub(super) quote: u8,
    pub(super) opener: usize,
    pub(super) closer: usize,
    pub(super) plain_end: Option<usize>,
    pub(super) plain_invalid: bool,
    pub(super) plain_pending_escape: bool,
    pub(super) plain_next: usize,
    pub(super) plain_run_start: Option<usize>,
}

pub(super) const INLINE_WRAPPER_ENTRIES: usize = 8;

pub(super) const INLINE_BARE_COOKIE_RANGES: usize = 8;
pub(super) const MAX_ACTIVE_ENCODED_COOKIE_SLOTS: usize = 16;
pub(super) const MAX_EXTRA_BARE_COOKIE_LAYERS: usize = 2;

/// Small inline sorted byte-range set for memoized unsafe starts; ordinary
/// inputs stay allocation-free and larger sets spill to a retained vector.
/// Invariant: the ranges are strictly ascending and disjoint half-open
/// `[lo, hi)` intervals (`lo < hi` and `prev_hi <= next_lo`).
#[derive(Default)]
pub(super) struct InlineByteRanges {
    pub(super) inline: [(usize, usize); INLINE_BARE_COOKIE_RANGES],
    pub(super) len: usize,
    pub(super) spill: Vec<(usize, usize)>,
}

impl InlineByteRanges {
    pub(super) fn push(&mut self, lo: usize, hi: usize) {
        if lo >= hi {
            return;
        }
        debug_assert!(lo < hi);
        if let Some((_, last_hi)) = self.last() {
            debug_assert!(last_hi <= lo);
        }
        if self.spill.is_empty() && self.len < INLINE_BARE_COOKIE_RANGES {
            self.inline[self.len] = (lo, hi);
            self.len += 1;
            return;
        }
        if self.spill.is_empty() {
            self.spill.extend_from_slice(&self.inline[..self.len]);
        }
        self.spill.push((lo, hi));
    }

    pub(super) fn last(&self) -> Option<(usize, usize)> {
        if self.spill.is_empty() {
            (self.len > 0).then(|| self.inline[self.len - 1])
        } else {
            self.spill.last().copied()
        }
    }

    pub(super) fn contains(&self, at: usize) -> bool {
        let ranges: &[(usize, usize)] = if self.spill.is_empty() {
            &self.inline[..self.len]
        } else {
            &self.spill
        };
        let index = ranges.partition_point(|&(_, hi)| hi <= at);
        index < ranges.len() && ranges[index].0 <= at
    }
}

/// One half-open `[lo, hi)` interval of contiguous bare-cookie scan loop-top
/// positions recorded while the scan was neutral (no open plain or escaped
/// quote) with the same `last_escaped_quote_run` history value.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct NeutralRange {
    pub(super) lo: usize,
    pub(super) hi: usize,
    pub(super) last_run: Option<usize>,
}

/// Small inline sorted neutral-range buffer; ordinary inputs stay
/// allocation-free and larger sets spill to a retained vector. Invariant: the
/// ranges are strictly ascending and disjoint (`lo < hi` and
/// `prev_hi <= next_lo`).
#[derive(Default)]
pub(super) struct InlineNeutralRanges {
    pub(super) inline: [NeutralRange; INLINE_BARE_COOKIE_RANGES],
    pub(super) len: usize,
    pub(super) spill: Vec<NeutralRange>,
}

impl InlineNeutralRanges {
    pub(super) fn push(&mut self, range: NeutralRange) {
        if range.lo >= range.hi {
            return;
        }
        debug_assert!(range.lo < range.hi);
        if let Some(last) = self.last() {
            debug_assert!(last.hi <= range.lo);
        }
        if self.spill.is_empty() && self.len < INLINE_BARE_COOKIE_RANGES {
            self.inline[self.len] = range;
            self.len += 1;
            return;
        }
        if self.spill.is_empty() {
            self.spill.extend_from_slice(&self.inline[..self.len]);
        }
        self.spill.push(range);
    }

    pub(super) fn last(&self) -> Option<NeutralRange> {
        if self.spill.is_empty() {
            (self.len > 0).then(|| self.inline[self.len - 1])
        } else {
            self.spill.last().copied()
        }
    }

    pub(super) fn lookup(&self, at: usize) -> Option<Option<usize>> {
        let ranges: &[NeutralRange] = if self.spill.is_empty() {
            &self.inline[..self.len]
        } else {
            &self.spill
        };
        let index = ranges.partition_point(|range| range.hi <= at);
        (index < ranges.len() && ranges[index].lo <= at).then(|| ranges[index].last_run)
    }

    pub(super) fn truncate_below(&mut self, limit: usize) {
        if self.spill.is_empty() {
            let mut write = 0;
            for read in 0..self.len {
                let mut range = self.inline[read];
                if range.lo >= limit {
                    break;
                }
                if range.hi > limit {
                    range.hi = limit;
                }
                if range.lo < range.hi {
                    self.inline[write] = range;
                    write += 1;
                }
            }
            self.len = write;
            return;
        }
        let mut write = 0;
        for read in 0..self.spill.len() {
            let mut range = self.spill[read];
            if range.lo >= limit {
                break;
            }
            if range.hi > limit {
                range.hi = limit;
            }
            if range.lo < range.hi {
                self.spill[write] = range;
                write += 1;
            }
        }
        self.spill.truncate(write);
        if self.spill.is_empty() {
            self.len = 0;
        }
    }
}

/// One certified neutral-state layer of a bare-cookie tail slot: the scan
/// start, the context key it depends on (`None` when the scan never used the
/// quote-closer context), and the neutral loop-top ranges it certifies.
#[derive(Default)]
pub(super) struct BareCookieNeutralLayer {
    pub(super) scan_start: usize,
    pub(super) context_key: Option<u8>,
    pub(super) landing_flag_set: bool,
    pub(super) ranges: InlineNeutralRanges,
}

impl BareCookieNeutralLayer {
    pub(super) fn matches_context(&self, context_key: u8) -> bool {
        self.context_key.is_none_or(|key| key == context_key)
    }

    pub(super) fn direct_hit(&self, start: usize, bytes: &[u8]) -> bool {
        start == self.scan_start
            || (!bare_cookie_interior_start(bytes, start) && self.ranges.lookup(start).is_some())
    }

    pub(super) fn splice_matches(&self, at: usize, last_escaped_quote_run: Option<usize>) -> bool {
        self.ranges.lookup(at).is_some_and(|cached_last_run| {
            last_escaped_quote_run.is_none() || last_escaped_quote_run == cached_last_run
        })
    }
}

/// One cached line-scoped bare-cookie tail scan: a primary certified neutral
/// layer plus a bounded set of extra layers for alternating quote phases,
/// sharing one endpoint and enclosing frame.
#[derive(Default)]
pub(super) struct BareCookieTailSlot {
    pub(super) valid: bool,
    pub(super) enclosing_quote: Option<u8>,
    pub(super) encoded_frame: Option<CookieEncodedFrame>,
    pub(super) scan_start: usize,
    pub(super) end: usize,
    pub(super) primary: BareCookieNeutralLayer,
    pub(super) extra: Vec<BareCookieNeutralLayer>,
}

impl BareCookieTailSlot {
    pub(super) fn matches_key(
        &self,
        enclosing_quote: Option<u8>,
        encoded_frame: Option<CookieEncodedFrame>,
    ) -> bool {
        self.valid && self.enclosing_quote == enclosing_quote && self.encoded_frame == encoded_frame
    }

    pub(super) fn layers(&self) -> impl Iterator<Item = &BareCookieNeutralLayer> {
        std::iter::once(&self.primary).chain(self.extra.iter())
    }

    pub(super) fn can_reuse_at(
        &self,
        start: usize,
        bytes: &[u8],
        context_key: u8,
        landing_quote_rejected: bool,
    ) -> bool {
        start < self.end
            && self.layers().any(|layer| {
                layer.matches_context(context_key)
                    && (!layer.landing_flag_set || landing_quote_rejected)
                    && layer.direct_hit(start, bytes)
            })
    }

    pub(super) fn can_splice_at(
        &self,
        at: usize,
        last_escaped_quote_run: Option<usize>,
        context_key: u8,
        landing_quote_rejected: bool,
    ) -> bool {
        at < self.end
            && self.layers().any(|layer| {
                layer.matches_context(context_key)
                    && (!layer.landing_flag_set || landing_quote_rejected)
                    && layer.splice_matches(at, last_escaped_quote_run)
            })
    }
}

/// Tracks the neutral loop-top state segments of one bare-cookie scan.
#[derive(Default)]
pub(super) struct BareCookieScanTracker {
    pub(super) ranges: InlineNeutralRanges,
    pub(super) current_range: Option<NeutralRange>,
    pub(super) last_escaped_quote_run: Option<usize>,
    pub(super) last_run_start: Option<usize>,
    pub(super) guard_max_safe_start: Option<usize>,
    pub(super) used_context: bool,
}

impl BareCookieScanTracker {
    pub(super) fn note_iteration_start(
        &mut self,
        iter_start: usize,
        neutral: bool,
        skip_start_point: bool,
    ) {
        if !neutral || skip_start_point {
            self.flush_range();
            return;
        }
        let last_run = self.last_escaped_quote_run;
        if let Some(current) = &mut self.current_range
            && current.hi == iter_start
            && current.last_run == last_run
        {
            current.hi = iter_start + 1;
            return;
        }
        self.flush_range();
        self.current_range = Some(NeutralRange {
            lo: iter_start,
            hi: iter_start + 1,
            last_run,
        });
    }

    pub(super) fn flush_range(&mut self) {
        if let Some(range) = self.current_range.take() {
            self.ranges.push(range);
        }
    }

    pub(super) fn finish(mut self, end: usize) -> (InlineNeutralRanges, bool) {
        self.flush_range();
        let clip = self.guard_max_safe_start.unwrap_or(end).min(end);
        self.ranges.truncate_below(clip);
        (self.ranges, self.used_context)
    }
}

pub(super) fn bare_cookie_plain_slot_index(enclosing_quote: Option<u8>) -> usize {
    match enclosing_quote {
        Some(b'"') => 1,
        Some(b'\'') => 2,
        _ => 0,
    }
}

pub(super) fn bare_cookie_context_key(memo: &AnchorScanMemo) -> u8 {
    memo.quote_closer.scan_context()
        | (u8::from(memo.anchor_probe_stop) << 2)
        | (u8::from(memo.anchor_probe_boundary_stop) << 3)
        | (u8::from(memo.legacy_auth_companion) << 4)
}

pub(super) fn bare_cookie_interior_start(bytes: &[u8], start: usize) -> bool {
    matches!(bytes.get(start), Some(b'"' | b'\'' | b'\\'))
        && !(start > 0 && matches!(bytes[start - 1], b'=' | b' ' | b'\t' | b',' | b';'))
}

pub(super) const EMPTY_PLAIN_SPAN: PlainQuoteSpan = PlainQuoteSpan {
    quote: 0,
    opener: 0,
    closer: 0,
    plain_end: None,
    plain_invalid: false,
    plain_pending_escape: false,
    plain_next: 0,
    plain_run_start: None,
};

/// Small inline plain-span storage so ordinary short records allocate nothing;
/// larger lines spill to a retained heap vector.
pub(super) struct InlinePlainSpans {
    pub(super) inline: [PlainQuoteSpan; INLINE_WRAPPER_ENTRIES],
    pub(super) len: usize,
    pub(super) spill: Vec<PlainQuoteSpan>,
}

impl Default for InlinePlainSpans {
    fn default() -> Self {
        Self {
            inline: [EMPTY_PLAIN_SPAN; INLINE_WRAPPER_ENTRIES],
            len: 0,
            spill: Vec::new(),
        }
    }
}

impl InlinePlainSpans {
    pub(super) fn clear(&mut self) {
        self.len = 0;
        self.spill.clear();
    }

    pub(super) fn push(&mut self, span: PlainQuoteSpan) {
        if self.spill.is_empty() && self.len < INLINE_WRAPPER_ENTRIES {
            self.inline[self.len] = span;
            self.len += 1;
        } else {
            if self.spill.is_empty() {
                self.spill.extend_from_slice(&self.inline[..self.len]);
            }
            self.spill.push(span);
        }
    }

    pub(super) fn last_mut(&mut self) -> Option<&mut PlainQuoteSpan> {
        if self.spill.is_empty() {
            self.inline[..self.len].last_mut()
        } else {
            self.spill.last_mut()
        }
    }

    pub(super) fn partition_point(&self, pred: impl Fn(&PlainQuoteSpan) -> bool) -> usize {
        if self.spill.is_empty() {
            self.inline[..self.len].partition_point(pred)
        } else {
            self.spill.partition_point(pred)
        }
    }

    pub(super) fn get_mut(&mut self, index: usize) -> Option<&mut PlainQuoteSpan> {
        if self.spill.is_empty() {
            self.inline[..self.len].get_mut(index)
        } else {
            self.spill.get_mut(index)
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct EncodedMapEntry {
    pub(super) key: usize,
    pub(super) value: Option<CookieEncodedFrame>,
}

pub(super) const EMPTY_ENCODED_ENTRY: EncodedMapEntry = EncodedMapEntry {
    key: 0,
    value: None,
};

/// Small inline breakpoint map for encoded wrapper frames so ordinary short
/// records allocate nothing; larger maps spill to a retained `BTreeMap`.
pub(super) struct InlineEncodedMap {
    pub(super) inline: [EncodedMapEntry; INLINE_WRAPPER_ENTRIES],
    pub(super) len: usize,
    pub(super) spill: BTreeMap<usize, Option<CookieEncodedFrame>>,
}

impl Default for InlineEncodedMap {
    fn default() -> Self {
        Self {
            inline: [EMPTY_ENCODED_ENTRY; INLINE_WRAPPER_ENTRIES],
            len: 0,
            spill: BTreeMap::new(),
        }
    }
}

impl InlineEncodedMap {
    pub(super) fn clear(&mut self) {
        self.len = 0;
        self.spill.clear();
    }

    pub(super) fn value_leq(&self, at: usize) -> Option<CookieEncodedFrame> {
        if !self.spill.is_empty() {
            return self
                .spill
                .range(..=at)
                .next_back()
                .and_then(|(_, value)| *value);
        }
        let index = self.inline[..self.len].partition_point(|entry| entry.key <= at);
        (index > 0).then(|| self.inline[index - 1].value).flatten()
    }

    pub(super) fn spill_inline(&mut self) {
        if self.spill.is_empty() && self.len > 0 {
            for entry in &self.inline[..self.len] {
                self.spill.insert(entry.key, entry.value);
            }
            self.len = 0;
        }
    }

    pub(super) fn upsert(&mut self, key: usize, value: Option<CookieEncodedFrame>) {
        if !self.spill.is_empty() {
            self.spill.insert(key, value);
            return;
        }
        let index = self.inline[..self.len].partition_point(|entry| entry.key < key);
        if index < self.len && self.inline[index].key == key {
            self.inline[index].value = value;
            return;
        }
        if self.len == INLINE_WRAPPER_ENTRIES {
            self.spill_inline();
            self.spill.insert(key, value);
            return;
        }
        self.inline.copy_within(index..self.len, index + 1);
        self.inline[index] = EncodedMapEntry { key, value };
        self.len += 1;
    }

    pub(super) fn assign_range(&mut self, start: usize, end: usize, frame: CookieEncodedFrame) {
        if start >= end {
            return;
        }
        let after = self.value_leq(end);
        if !self.spill.is_empty() {
            while let Some((&key, _)) = self
                .spill
                .range((
                    std::ops::Bound::Excluded(start),
                    std::ops::Bound::Excluded(end),
                ))
                .next_back()
            {
                self.spill.remove(&key);
            }
            self.spill.insert(start, Some(frame));
            self.spill.insert(end, after);
            return;
        }
        let mut write = 0usize;
        for read in 0..self.len {
            let entry = self.inline[read];
            if !(entry.key > start && entry.key < end) {
                self.inline[write] = entry;
                write += 1;
            }
        }
        self.len = write;
        self.upsert(start, Some(frame));
        self.upsert(end, after);
    }
}

/// Incremental line index for plain wrapper quote state and validated encoded
/// wrapper frames. Queries at or behind the scanned horizon binary-search the
/// retained intervals/map; forward queries extend the scan once per byte.
#[derive(Default)]
pub(super) struct WrapperLineIndex {
    pub(super) line_start: usize,
    pub(super) scanned_to: usize,
    pub(super) encoded_floor: usize,
    pub(super) plain_spans: InlinePlainSpans,
    pub(super) encoded: InlineEncodedMap,
}

impl WrapperLineIndex {
    pub(super) fn reset_line(&mut self, line_start: usize) {
        self.line_start = line_start;
        self.scanned_to = line_start;
        self.encoded_floor = line_start;
        self.plain_spans.clear();
        self.encoded.clear();
    }

    pub(super) fn plain_frame_at(&self, at: usize) -> Option<(u8, usize)> {
        let index = self.plain_spans.partition_point(|span| span.opener < at);
        if index == 0 {
            return None;
        }
        let span = if self.plain_spans.spill.is_empty() {
            self.plain_spans.inline[index - 1]
        } else {
            self.plain_spans.spill[index - 1]
        };
        (span.closer >= at).then_some((span.quote, span.opener))
    }

    pub(super) fn encoded_frame_at(&self, at: usize) -> Option<CookieEncodedFrame> {
        self.encoded
            .value_leq(at)
            .filter(|frame| frame.opener >= self.encoded_floor)
    }

    pub(super) fn assign_encoded_range(
        &mut self,
        start: usize,
        end: usize,
        frame: CookieEncodedFrame,
    ) {
        self.encoded.assign_range(start, end, frame);
    }
}

/// Probe-local fields saved and replaced by [`AnchorProbeGuard`].
///
/// The line-scoped shared caches stay in place on the outer memo so a nested
/// probe reuses them without moving kilobytes of state per anchor.
#[derive(Default)]
pub(super) struct ProbeLocalState {
    pub(super) legacy_auth_companion: bool,
    pub(super) unquoted_oauth_spans: [UnquotedOAuthSpanMemo; 2],
    pub(super) last_anchor: Option<(usize, u8, bool)>,
    pub(super) anchor_verdicts: BTreeMap<(usize, u8), bool>,
    pub(super) anchor_probe_stop: bool,
    pub(super) anchor_probe_boundary_stop: bool,
    pub(super) landing_quote_rejected: bool,
    pub(super) legacy_empty_chain: BTreeMap<usize, bool>,
    pub(super) cookie_plain_repr: Option<(usize, bool)>,
    pub(super) conninfo_line: ConninfoLineMemo,
}

/// Flag mode for a nested anchor probe.
#[derive(Clone, Copy)]
pub(super) enum AnchorProbeMode {
    /// Standard owner probe: treat any canonical anchor as a stopping boundary.
    Owner,
    /// Non-empty-span boundary probe: allow the tail walk to stop at a canonical
    /// anchor after a rejected landing.
    Boundary,
}

/// Scoped probe on an [`AnchorScanMemo`] that installs fresh probe-local state,
/// keeps the shared line-scoped caches in place, and restores the saved local
/// state on drop, including early returns and nested probes.
#[must_use]
pub(super) struct AnchorProbeGuard<'a> {
    pub(super) memo: &'a mut AnchorScanMemo,
    pub(super) saved: ProbeLocalState,
}

impl Deref for AnchorProbeGuard<'_> {
    type Target = AnchorScanMemo;

    fn deref(&self) -> &Self::Target {
        self.memo
    }
}

impl DerefMut for AnchorProbeGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.memo
    }
}

impl Drop for AnchorProbeGuard<'_> {
    fn drop(&mut self) {
        self.memo.swap_probe_local_state(&mut self.saved);
    }
}

impl AnchorScanMemo {
    /// Reset caches that can depend on an earlier bounded prefix length while
    /// keeping the line wrapper index valid for identical growing prefixes.
    pub(super) fn retain_monotonic_cookie_caches_for_grown_prefix(&mut self) {
        let cookie_wrapper_index = std::mem::take(&mut self.cookie_wrapper_index);
        *self = Self {
            cookie_wrapper_index,
            ..Self::default()
        };
    }

    /// Enter a nested probe with fresh probe-local state and the requested
    /// stop flags while continuing to share the line-scoped caches.
    pub(super) fn probe_local_state(&mut self, mode: AnchorProbeMode) -> AnchorProbeGuard<'_> {
        let mut saved = ProbeLocalState::default();
        self.swap_probe_local_state(&mut saved);
        self.anchor_probe_stop = true;
        self.anchor_probe_boundary_stop = matches!(mode, AnchorProbeMode::Boundary);
        AnchorProbeGuard { memo: self, saved }
    }

    /// Exchange the probe-local fields with `other`. Destructuring `self`
    /// without a wildcard classifies every field, so a newly added field fails
    /// to compile until it is declared shared or probe-local.
    pub(super) fn swap_probe_local_state(&mut self, other: &mut ProbeLocalState) {
        let Self {
            quote_closer: _,
            brackets: _,
            cookie_wrapper_index: _,
            serialized_wrapper_arities: _,
            bare_cookie_plain_slots: _,
            bare_cookie_encoded_slots: _,
            strict_quoted_tail_slots: _,
            strict_value_tail_slots: _,
            whitespace_tail: _,
            prose_tail: _,
            handoff_tails: _,
            bare_fail_closed_tails: _,
            bare_query_value_tail: _,
            legacy_auth_companion,
            unquoted_oauth_spans,
            last_anchor,
            anchor_verdicts,
            anchor_probe_stop,
            anchor_probe_boundary_stop,
            landing_quote_rejected,
            legacy_empty_chain,
            cookie_plain_repr,
            conninfo_line,
        } = self;
        std::mem::swap(legacy_auth_companion, &mut other.legacy_auth_companion);
        std::mem::swap(unquoted_oauth_spans, &mut other.unquoted_oauth_spans);
        std::mem::swap(last_anchor, &mut other.last_anchor);
        std::mem::swap(anchor_verdicts, &mut other.anchor_verdicts);
        std::mem::swap(anchor_probe_stop, &mut other.anchor_probe_stop);
        std::mem::swap(
            anchor_probe_boundary_stop,
            &mut other.anchor_probe_boundary_stop,
        );
        std::mem::swap(landing_quote_rejected, &mut other.landing_quote_rejected);
        std::mem::swap(legacy_empty_chain, &mut other.legacy_empty_chain);
        std::mem::swap(cookie_plain_repr, &mut other.cookie_plain_repr);
        std::mem::swap(conninfo_line, &mut other.conninfo_line);
    }

    pub(super) fn bare_cookie_tail_hit(
        &mut self,
        bytes: &[u8],
        start: usize,
        enclosing_quote: Option<u8>,
        encoded_frame: Option<CookieEncodedFrame>,
        context_key: u8,
        landing_quote_rejected: bool,
    ) -> Option<usize> {
        if encoded_frame.is_none() {
            let slot = &self.bare_cookie_plain_slots[bare_cookie_plain_slot_index(enclosing_quote)];
            return (slot.matches_key(enclosing_quote, None)
                && slot.can_reuse_at(start, bytes, context_key, landing_quote_rejected))
            .then_some(slot.end);
        }
        self.bare_cookie_encoded_slots
            .retain(|slot| slot.end > start);
        self.bare_cookie_encoded_slots
            .iter()
            .find(|slot| {
                slot.matches_key(enclosing_quote, encoded_frame)
                    && slot.can_reuse_at(start, bytes, context_key, landing_quote_rejected)
            })
            .map(|slot| slot.end)
    }

    pub(super) fn bare_cookie_tail_splice(
        &mut self,
        at: usize,
        enclosing_quote: Option<u8>,
        encoded_frame: Option<CookieEncodedFrame>,
        context_key: u8,
        last_escaped_quote_run: Option<usize>,
        landing_quote_rejected: bool,
    ) -> Option<usize> {
        if encoded_frame.is_none() {
            let slot = &self.bare_cookie_plain_slots[bare_cookie_plain_slot_index(enclosing_quote)];
            return (slot.matches_key(enclosing_quote, None)
                && slot.can_splice_at(
                    at,
                    last_escaped_quote_run,
                    context_key,
                    landing_quote_rejected,
                ))
            .then_some(slot.end);
        }
        self.bare_cookie_encoded_slots.retain(|slot| slot.end > at);
        self.bare_cookie_encoded_slots
            .iter()
            .find(|slot| {
                slot.matches_key(enclosing_quote, encoded_frame)
                    && slot.can_splice_at(
                        at,
                        last_escaped_quote_run,
                        context_key,
                        landing_quote_rejected,
                    )
            })
            .map(|slot| slot.end)
    }

    pub(super) fn store_bare_cookie_tail(
        &mut self,
        start: usize,
        enclosing_quote: Option<u8>,
        encoded_frame: Option<CookieEncodedFrame>,
        new_slot: BareCookieTailSlot,
    ) {
        if encoded_frame.is_none() {
            let slot =
                &mut self.bare_cookie_plain_slots[bare_cookie_plain_slot_index(enclosing_quote)];
            if !slot.matches_key(enclosing_quote, None) {
                *slot = new_slot;
            } else {
                merge_bare_cookie_tail_slot(slot, start, new_slot);
            }
            return;
        }
        self.bare_cookie_encoded_slots
            .retain(|entry| entry.end > start);
        if let Some(index) = self
            .bare_cookie_encoded_slots
            .iter()
            .position(|entry| entry.matches_key(enclosing_quote, encoded_frame))
        {
            merge_bare_cookie_tail_slot(
                &mut self.bare_cookie_encoded_slots[index],
                start,
                new_slot,
            );
            return;
        }
        if self.bare_cookie_encoded_slots.len() >= MAX_ACTIVE_ENCODED_COOKIE_SLOTS
            && let Some((evict, _)) = self
                .bare_cookie_encoded_slots
                .iter()
                .enumerate()
                .min_by_key(|(_, entry)| entry.end)
        {
            self.bare_cookie_encoded_slots.swap_remove(evict);
        }
        self.bare_cookie_encoded_slots.push(new_slot);
    }

    pub(super) fn strict_tail_hit(
        &self,
        kind: StrictTailSlotKind,
        probe_stop: bool,
        key: &StrictValueTailKey,
        scan_frame_start: usize,
        probe: TailSplicePoint,
    ) -> Option<(usize, usize, Option<usize>)> {
        let banks = match kind {
            StrictTailSlotKind::RecordTail => &self.strict_quoted_tail_slots,
            StrictTailSlotKind::ListValue => &self.strict_value_tail_slots,
        };
        banks[usize::from(probe_stop)]
            .iter()
            .find_map(|slot| slot.matches(key, scan_frame_start, probe))
    }

    pub(super) fn store_strict_tail(
        &mut self,
        kind: StrictTailSlotKind,
        probe_stop: bool,
        new_slot: StrictValueTailSlot,
    ) {
        let banks = match kind {
            StrictTailSlotKind::RecordTail => &mut self.strict_quoted_tail_slots,
            StrictTailSlotKind::ListValue => &mut self.strict_value_tail_slots,
        };
        let bank = &mut banks[usize::from(probe_stop)];
        if let Some(slot) = bank.iter_mut().find(|slot| slot.key == new_slot.key) {
            let keep_existing = match (slot.frame_start, new_slot.frame_start) {
                (None, _) => true,
                (Some(existing), Some(new)) => existing == new,
                (Some(_), None) => false,
            } && slot.scan_start <= new_slot.scan_start
                && new_slot.scan_start < slot.end
                && slot.end >= new_slot.end;
            if !keep_existing {
                *slot = new_slot;
            }
            return;
        }
        if let Some(slot) = bank.iter_mut().find(|slot| slot.key.is_none()) {
            *slot = new_slot;
            return;
        }
        if let Some(victim) = bank
            .iter()
            .enumerate()
            .min_by_key(|(_, slot)| (slot.end, slot.end.saturating_sub(slot.scan_start)))
            .map(|(index, _)| index)
            && new_slot.end >= bank[victim].end
        {
            bank[victim] = new_slot;
        }
    }
}

/// Merge a fresh bare-cookie scan slot into the existing slot for the same
/// enclosing frame. Layers only combine when both slots share one endpoint;
/// a different endpoint keeps the existing slot when it already covers the
/// incoming span and otherwise replaces it.
pub(super) fn merge_bare_cookie_tail_slot(
    slot: &mut BareCookieTailSlot,
    start: usize,
    new_slot: BareCookieTailSlot,
) {
    let end = new_slot.end;
    if slot.end != end {
        let keep_existing = slot.scan_start <= start && start < slot.end && slot.end >= end;
        if !keep_existing {
            *slot = new_slot;
        }
        return;
    }
    let new_layer = new_slot.primary;
    slot.scan_start = slot.scan_start.min(new_layer.scan_start);
    let same_layer = |layer: &BareCookieNeutralLayer| {
        layer.scan_start == new_layer.scan_start && layer.context_key == new_layer.context_key
    };
    if same_layer(&slot.primary) {
        slot.primary = new_layer;
        return;
    }
    if let Some(layer) = slot.extra.iter_mut().find(|layer| same_layer(layer)) {
        *layer = new_layer;
        return;
    }
    if slot.extra.len() < MAX_EXTRA_BARE_COOKIE_LAYERS {
        slot.extra.push(new_layer);
    } else {
        slot.extra.rotate_left(1);
        *slot.extra.last_mut().expect("extra layers non-empty") = new_layer;
    }
}

/// Which tail guards apply to a resolved bare token or diagnostic tail.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TailGuardPolicy {
    None,
    InactiveReservedAnchor,
    SchemeCorrelation,
    /// Guard structural landings (closers, colon, quotes) while keeping the
    /// legacy whitespace/comma/logfmt prose boundary behaviour.
    StructuralLanding,
    /// An unclosed or malformed quoted credential never accepts closing
    /// structure or `&` as clean endpoints and fails closed across them.
    UnclosedQuoted,
}

/// Whether a resolved tail suffix keeps the residual (already-redacted)
/// contract or the live credential-aware contract.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum TailSuffixMode {
    /// Canonical literal `***` residuals keep only separator and quoted-content
    /// guards, without treating unquoted nested scheme words as live secrets.
    LegacyResidual,
    /// Live resolved credentials fail closed on unquoted nested schemes, correlation
    /// tokens, separator continuations, and credential-bearing quotes closed.
    CredentialAware,
}

/// How a bare value classifies a `,` it reaches.
///
/// `RecordTail` is the strict lanes' original rule: a comma ends the value
/// only when followed by a record tail or recognized anchor (otherwise it is
/// value content). `CommaOwsList` is the scheme-less fail-closed value's rule
/// (the `api_key_headers` lane and a bare value no scheme vouches for): a
/// comma followed by RFC 9110 OWS separates two values of one header and
/// continues the credential into the next list element, except before a
/// nonempty `name=value` field (left outside for the logfmt lane), a closer or
/// quote terminator, or a recognized anchor. `UnknownSchemeOwsList`
/// additionally treats a following `#auth-param` list separator as belonging to
/// the unknown scheme's credential, so `CustomScheme k1, token=secret` masks
/// whole while a later logfmt field still survives. Quoted, escaped-quoted, and
/// wrapper-quoted frames keep the strict walk in every mode, because their
/// closer, not a comma, is the value boundary.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum StrictCommaMode {
    RecordTail,
    CommaOwsList,
    /// The legacy `auth_headers` list walk, which also stops before an empty
    /// nested legacy header instead of manufacturing a fallback span.
    LegacyCommaOwsList,
    UnknownSchemeOwsList,
    /// A query-parameter value behind `?`/`&`: atomic, stopping at ASCII or
    /// Python whitespace, literal odd-backslash `\t`, query `&`, and clean
    /// record, anchor, closer, or quote boundaries, with no list continuation
    /// or separator recording.
    UriQuery,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TailDecision {
    Accept,
    Reject,
    Continue(usize),
}

/// A validated escaped serialized-string frame enclosing a bare cookie
/// value: its delimiter quote and backslash arity, plus its span for caching.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct CookieEncodedFrame {
    pub(super) opener: usize,
    pub(super) closer_run_start: usize,
    pub(super) quote: u8,
    pub(super) arity: usize,
}

/// Monotonic line-scoped tracker for unescaped quotes before a conninfo
/// value, reset at each line break. Each value walk reads the open-quote state
/// at its own start, so a later JSON-shaped suffix cannot masquerade as an
/// enclosing wrapper and the total scan stays O(N) with no allocation.
pub(super) struct ConninfoOpenQuotes {
    pub(super) scan_pos: usize,
    pub(super) double_open: bool,
    pub(super) single_open: bool,
}

impl ConninfoOpenQuotes {
    pub(super) fn new() -> Self {
        Self {
            scan_pos: 0,
            double_open: false,
            single_open: false,
        }
    }

    pub(super) fn opens_at(&mut self, text: &str, pos: usize) -> (bool, bool) {
        let bytes = text.as_bytes();
        let mut i = self.scan_pos;
        while i < pos {
            match bytes[i] {
                b'\r' | b'\n' => {
                    self.double_open = false;
                    self.single_open = false;
                    i += 1;
                }
                b'\\' => {
                    let run_start = i;
                    while i < pos && bytes[i] == b'\\' {
                        i += 1;
                    }
                    if i < pos && matches!(bytes[i], b'"' | b'\'') && (i - run_start) % 2 == 1 {
                        i += 1;
                    }
                }
                b'"' => {
                    self.double_open = !self.double_open;
                    i += 1;
                }
                b'\'' => {
                    self.single_open = !self.single_open;
                    i += 1;
                }
                _ => i += 1,
            }
        }
        self.scan_pos = pos;
        (self.double_open, self.single_open)
    }
}

/// Sentinel for an absent position in [`ConninfoContainerSpan`].
pub(super) const CONNINFO_NO_POS: usize = usize::MAX;

/// Maximum backslash-run arity whose conninfo container structure is built.
/// Three levels of JSON-in-JSON serialization reach arity 7 and four reach 15,
/// so 8 bounds the per-line cache to at most 9 views while covering the
/// practical nesting floor; deeper escapes fail closed instead of building an
/// unbounded per-arity line view.
pub(super) const MAX_CONNINFO_ARITY: usize = 8;

/// One container opener on the conninfo line's structural view, with its
/// matching closer and the last depth-0 credential-named object key inside it.
#[derive(Clone, Copy, Default)]
pub(super) struct ConninfoContainerSpan {
    pub(super) open_pos: usize,
    pub(super) close_pos: usize,
    pub(super) open_byte: u8,
    pub(super) last_cred_key_pos: usize,
    pub(super) parent: u32,
}

impl ConninfoContainerSpan {
    pub(super) fn active_at(self, pos: usize) -> bool {
        pos > self.open_pos && (self.close_pos == CONNINFO_NO_POS || pos <= self.close_pos)
    }

    pub(super) fn has_credential_key_from(self, from: usize) -> bool {
        self.last_cred_key_pos != CONNINFO_NO_POS && self.last_cred_key_pos >= from
    }
}

/// Structural view of one conninfo line at one escape arity: a single opener
/// stays in the inline slot without allocating, while lines with multiple
/// openers spill into the retained, opener-ordered table plus a segment tree
/// over closer positions for `O(log K)` active-container lookup.
#[derive(Default)]
pub(super) struct ConninfoArityView {
    pub(super) arity: usize,
    pub(super) inline: ConninfoContainerSpan,
    pub(super) inline_valid: bool,
    pub(super) spilled: bool,
    pub(super) spans: Vec<ConninfoContainerSpan>,
    /// Iterative segment tree of maximum `close_pos`; only populated when
    /// `spans` is spilled (a single opener resolves from `inline`).
    pub(super) max_close: Vec<usize>,
}

impl ConninfoArityView {
    pub(super) fn build_close_tree(&mut self) {
        let count = self.spans.len();
        if count == 0 {
            self.max_close.clear();
            return;
        }
        let size = count.next_power_of_two();
        self.max_close.clear();
        self.max_close.resize(size * 2, 0);
        for (index, span) in self.spans.iter().enumerate() {
            self.max_close[size + index] = span.close_pos;
        }
        for node in (1..size).rev() {
            self.max_close[node] = self.max_close[node * 2].max(self.max_close[node * 2 + 1]);
        }
    }

    pub(super) fn find_rightmost_active(
        &self,
        node: usize,
        left: usize,
        right: usize,
        max_index: usize,
        pos: usize,
    ) -> Option<usize> {
        if left > max_index || self.max_close[node] < pos {
            return None;
        }
        if left == right {
            return Some(left);
        }
        let mid = left + (right - left) / 2;
        self.find_rightmost_active(node * 2 + 1, mid + 1, right, max_index, pos)
            .or_else(|| self.find_rightmost_active(node * 2, left, mid, max_index, pos))
    }

    pub(super) fn rightmost_active(&self, max_index: usize, pos: usize) -> Option<usize> {
        let size = self.max_close.len() / 2;
        // Find the rightmost leaf in `[0, max_index]` whose closer is at or
        // after `pos`, skipping subtrees whose maximum closer is too early
        // and backtracking left when a later sibling only contains inactive
        // spans. Ancestor links are never walked.
        self.find_rightmost_active(1, 0, size - 1, max_index, pos)
    }

    pub(super) fn active_at(&self, pos: usize) -> Option<ConninfoContainerSpan> {
        if !self.spilled {
            let span = self.inline;
            return (self.inline_valid && span.active_at(pos)).then_some(span);
        }
        let index = self.spans.partition_point(|span| span.open_pos < pos);
        let current = index.checked_sub(1)?;
        let found = self.rightmost_active(current, pos)?;
        Some(self.spans[found])
    }
}

/// Quoted credential-named key positions and bracket-depth transitions for
/// one scanned range. Kept in independent instances for the line-wide and
/// enclosing-wrapper scans so their depth baselines never share or corrupt
/// each other's cache.
#[derive(Default)]
pub(super) struct CredentialKeyIndex {
    pub(super) credential_keys: BTreeMap<usize, Vec<usize>>,
    pub(super) depth_events: Vec<(usize, usize)>,
}

impl CredentialKeyIndex {
    pub(super) fn clear(&mut self) {
        self.credential_keys.clear();
        self.depth_events.clear();
    }

    pub(super) fn has_key_in(&self, start: usize, stop: usize) -> bool {
        let depth = self
            .depth_events
            .partition_point(|&(pos, _)| pos <= start)
            .checked_sub(1)
            .map_or(0, |index| self.depth_events[index].1);
        self.credential_keys.get(&depth).is_some_and(|positions| {
            let first = positions.partition_point(|&pos| pos < start);
            positions[first..].first().is_some_and(|&pos| pos <= stop)
        })
    }
}

/// Line-scoped conninfo memo caching one [`ConninfoArityView`] per escape arity
/// in `0..=MAX_CONNINFO_ARITY` seen on the current line (at most 9 views, each
/// built once in `O(line length)`). Alternating serializer depths reuse their
/// built views instead of rebuilding the line, while a single active arity
/// stays in the allocation-free inline slot; an arity above the cap returns no
/// view and fails closed.
#[derive(Default)]
pub(super) struct ConninfoLineMemo {
    pub(super) line_valid: bool,
    pub(super) line_start: usize,
    pub(super) line_end: usize,
    pub(super) primary: ConninfoArityView,
    pub(super) primary_valid: bool,
    pub(super) extra: Vec<ConninfoArityView>,
    /// Memoized strict sibling-sequence verdicts keyed by
    /// `(start, stop, allow_escaped_ws)` on the current line, where `stop`
    /// bounds validation to the active container's closer; one validation
    /// records every sibling start and parser boundary it visited, plus the
    /// closed inner-container tail pairs it finalized.
    pub(super) sibling_sequences: BTreeMap<(usize, usize, bool), bool>,
    /// Clean record endpoints when independent trailing text is admitted.
    /// `None` records a rejected tail; a cached endpoint is exclusive.
    pub(super) independent_sibling_sequences: BTreeMap<(usize, usize, bool), Option<usize>>,
    /// Reused scratch list of offsets visited by one sibling validation.
    pub(super) sibling_starts: Vec<usize>,
    /// Reused scratch stack of post-value offsets inside open containers.
    pub(super) frame_starts: Vec<usize>,
    /// Reused scratch list of `(start, inner_close)` pairs finalized when a
    /// nested container closed cleanly during one sibling validation.
    pub(super) closed_sibling_sequences: Vec<(usize, usize)>,
    /// Whether the lazy line credential-key scan below has run.
    pub(super) credential_keys_valid: bool,
    /// Quoted credential-named keys on the current line keyed by bracket
    /// depth, ordered by offset; lets a record-field tail reject a
    /// credential sibling without rescanning the line per member.
    pub(super) line_credential_keys: CredentialKeyIndex,
    /// Bounds of the active enclosing-wrapper credential-key scan.
    pub(super) wrapper_credential_key_bounds: Option<(usize, usize, bool)>,
    /// Credential-named keys inside the active enclosing wrapper's interior.
    pub(super) wrapper_credential_keys: CredentialKeyIndex,
    /// Whether the lazy record-continuation prefix scan below has run.
    pub(super) record_value_prefixes_valid: bool,
    /// Item positions preceded by a complete strict JSON sequence on this
    /// line, ordered by offset. This recognizes later same-line array values
    /// without reparsing the prefix for every credential.
    pub(super) record_value_prefixes: Vec<usize>,
}
