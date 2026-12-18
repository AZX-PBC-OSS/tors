//! The shared bounded streaming driver for the HTML lane: decoded bytes are
//! turned into tokenizer feed windows once here, so every zero-DOM pass
//! (`TitleScanner`, `UnclosedScriptStyleSink`, the link scanner, and the
//! main-content scanners) shares the same 8 KiB transcode-and-feed policy.

use encoding_rs::CoderResult;
use html5ever::buffer_queue::BufferQueue;
use html5ever::interface::TokenizerResult;
use html5ever::tendril::StrTendril;
use html5ever::tokenizer::{TokenSink, Tokenizer, TokenizerOpts};

use crate::html_encoding::HtmlDecoding;

/// Construct a streaming tokenizer with BOM discard disabled.
///
/// `discard_bom` is a stream-once rule that html5ever re-applies at the head
/// of every `BufferQueue` it is handed, and each bounded feed is a fresh
/// queue. Leaving it on would silently drop a U+FEFF landing at a feed
/// boundary. The lane already strips the document's single leading BOM at
/// decode time, so disabling tokenizer BOM discard keeps chunk boundaries
/// transparent.
pub(super) fn new_stream_tokenizer<S: TokenSink>(sink: S) -> Tokenizer<S> {
    Tokenizer::new(
        sink,
        TokenizerOpts {
            discard_bom: false,
            ..Default::default()
        },
    )
}

/// Drive `sink` over `decoding` in bounded [`FEED_CHUNK`] windows, stopping
/// early once `is_done` returns `true` and calling `Tokenizer::end` only when
/// the scan reaches EOF.
pub(super) fn run_streamed<S: TokenSink>(
    sink: S,
    decoding: HtmlDecoding<'_>,
    mut is_done: impl FnMut(&S) -> bool,
) -> S {
    let tokenizer = new_stream_tokenizer(sink);
    stream_decoded(decoding, |chunk| {
        feed_chunk(&tokenizer, chunk);
        !is_done(&tokenizer.sink)
    });
    if !is_done(&tokenizer.sink) {
        tokenizer.end();
    }
    tokenizer.sink
}

/// The lane's stream window: tokenizer feeds and transcoding decode windows
/// use this size, so the parser's working set and the decode buffer each stay
/// at one 8 KiB window.
pub(crate) const FEED_CHUNK: usize = 8 * 1024;

/// The end of the next bounded feed into a stream tokenizer: at most
/// [`FEED_CHUNK`] bytes, extended to the next character boundary so a feed is
/// always a whole `&str` slice (the tokenizer reads characters, not bytes).
fn feed_end(rest: &str) -> usize {
    let mut end = FEED_CHUNK.min(rest.len());
    while !rest.is_char_boundary(end) {
        end += 1;
    }
    end
}

/// Drive `tokenizer` to `Done` over one fresh [`BufferQueue`], so the queue
/// (and the tendril it owns) is released before the next feed.
pub(super) fn feed_chunk<S: TokenSink>(tokenizer: &Tokenizer<S>, chunk: &str) {
    let queue = BufferQueue::default();
    queue.push_back(StrTendril::from(chunk));
    loop {
        match tokenizer.feed(&queue) {
            TokenizerResult::Done => return,
            // A script end tag suspends tokenization for the sink's handle;
            // this lane's sinks ignore the handle, so resume immediately.
            TokenizerResult::Script(..) | TokenizerResult::EncodingIndicator(..) => continue,
        }
    }
}

/// Stream `decoding` into `consume` in bounded [`FEED_CHUNK`] windows.
///
/// `consume` receives the next decoded text window and returns `true` to keep
/// streaming or `false` to stop early once the scan has its answer; the rest
/// of the document is then neither decoded nor fed. A borrowed UTF-8 document
/// is sliced in place; a transcoded one is decoded one bounded window at a
/// time into a reused buffer. Windows never split a UTF-8 character.
pub(super) fn stream_decoded<F>(decoding: HtmlDecoding<'_>, mut consume: F)
where
    F: FnMut(&str) -> bool,
{
    match decoding {
        HtmlDecoding::Borrowed(text) => {
            let mut rest = text;
            while !rest.is_empty() {
                let end = feed_end(rest);
                let (chunk, tail) = rest.split_at(end);
                if !consume(chunk) {
                    return;
                }
                rest = tail;
            }
        }
        HtmlDecoding::Transcoded(encoding, body) => {
            let mut decoder = encoding.new_decoder_without_bom_handling();
            // `decode_to_string` fills the string's spare capacity, so clearing
            // (not reallocating) each round keeps the decoded window at one
            // [`FEED_CHUNK`] while the consumer runs over it.
            let mut decoded = String::with_capacity(FEED_CHUNK);
            let mut tail = body;
            loop {
                let end = tail.len().min(FEED_CHUNK);
                let is_last = end == tail.len();
                let (slice, rest) = tail.split_at(end);
                let mut src = slice;
                loop {
                    decoded.clear();
                    let (result, read, _replaced) =
                        decoder.decode_to_string(src, &mut decoded, is_last);
                    src = &src[read..];
                    if !consume(&decoded) {
                        return;
                    }
                    if result == CoderResult::InputEmpty {
                        break;
                    }
                }
                if is_last {
                    return;
                }
                tail = rest;
            }
        }
    }
}
