//! The HTML lane: the markdown conversion, the exclusion selectors, the
//! streaming title scan and its context stack, the byte-boundary decoding, and
//! the fused extraction.

use super::*;

#[test]
fn html_conversion_is_the_clean_body_only() {
    let converted = to_markdown(
        POLLUTED_HTML.as_bytes().to_vec(),
        Some("no-leak.html"),
        None,
        Backend::Auto,
        None,
    )
    .unwrap();
    assert_eq!(converted.format, "html");
    for noise in [
        "Page Title",
        "color: red",
        "console.log",
        "tracking junk",
        "title:",
    ] {
        assert!(
            !converted.output.contains(noise),
            "HTML noise leaked into the body markdown: {noise:?}"
        );
    }
    assert!(converted.output.contains("# Real Heading"));
    assert!(
        converted
            .output
            .contains("[field handbook](https://handbook.example.com/torque)")
    );
    // entities fully decoded: &#233; -> é
    assert!(converted.output.contains("café"));
    // GFM table with a delimiter row: the bar the chunker keys on.
    // Cell padding is the engine's choice, so the header row is matched
    // structurally (a pipe row carrying the cell texts) and the
    // delimiter row by its character class.
    let header_row = converted
        .output
        .lines()
        .any(|l| l.starts_with('|') && l.contains("Unit") && l.contains("Status"));
    let delimiter_row = converted.output.lines().any(|l| {
        l.starts_with('|')
            && l.contains("--")
            && l.chars().all(|c| matches!(c, '|' | '-' | ':' | ' '))
    });
    assert!(
        header_row,
        "no GFM table header row in: {:?}",
        converted.output
    );
    assert!(
        delimiter_row,
        "no GFM table delimiter row in: {:?}",
        converted.output
    );
}

/// A page with every boilerplate family around one article: the
/// `exclude_tags` pins' fixture. Each excluded element carries nested
/// markup of its own (links, a list, a div wrapper), so a caller
/// relying on the exclusion can see whether the whole subtree goes or
/// only the wrapper tag was unwrapped.
const BOILERPLATE_HTML: &str = "<!DOCTYPE html>\
<html><head><title>Quarterly report</title><style>.nav { display: block; }</style></head>\
<body><nav><ul><li><a href=\"/\">Home</a></li><li><a href=\"/q3\">Q3</a></li></ul></nav>\
<aside><p>Related: <em>torque specs</em></p></aside>\
<main><h1>Pump overhaul</h1><p>The bushing torque spec is 42 Nm.</p></main>\
<footer><div><p>&copy; 2026 &mdash; legal boilerplate</p></div></footer>\
<script>window.tracker = \"noise\";</script>\
<noscript><p>Enable JavaScript to see navigation</p></noscript>\
</body></html>";

fn html_with_exclusions(tags: &[&str]) -> Converted {
    let owned: Vec<String> = tags.iter().map(|tag| (*tag).to_string()).collect();
    to_markdown_with(
        BOILERPLATE_HTML.as_bytes().to_vec(),
        Some("report.html"),
        None,
        Backend::Auto,
        None,
        ConvertOptions {
            exclude_tags: Some(&owned),
            ..Default::default()
        },
    )
    .unwrap()
}

#[test]
fn html_exclude_tags_drop_the_whole_subtree_and_keep_sibling_content() {
    // Exclusion drops the elements AND every nested descendant (the em
    // inside aside, the p inside footer's div), never merely unwrapping
    // the tag and keeping the text. The baseline conversion comes first
    // for the tags this engine renders by default: a tag it already
    // drops would prove nothing.
    let default_output = to_markdown(
        BOILERPLATE_HTML.as_bytes().to_vec(),
        Some("report.html"),
        None,
        Backend::Auto,
        None,
    )
    .unwrap();
    assert!(default_output.output.contains("torque specs"));
    assert!(default_output.output.contains("legal boilerplate"));

    let converted =
        html_with_exclusions(&["nav", "aside", "footer", "script", "style", "noscript"]);
    assert_eq!(converted.format, "html");
    for noise in [
        "Home",
        "Q3",
        "Related",
        "torque specs",
        "legal boilerplate",
        "noise",
        "Enable JavaScript",
        "display: block",
    ] {
        assert!(
            !converted.output.contains(noise),
            "an excluded subtree leaked into the output: {noise:?}"
        );
    }
    assert!(converted.output.contains("# Pump overhaul"));
    assert!(
        converted
            .output
            .contains("The bushing torque spec is 42 Nm.")
    );
    // The page carries a <title>; metadata extraction stays off, so the
    // exclusion path emits no YAML frontmatter either.
    assert!(!converted.output.starts_with("---"));
    assert!(!converted.output.contains("title:"));
}

#[test]
fn html_exclude_tags_of_nothing_is_the_identity() {
    // An empty exclusion list is the same call as none at all (the
    // binding layer normalizes it to `None`, but the core's own
    // contract must hold too).
    let plain = to_markdown(
        BOILERPLATE_HTML.as_bytes().to_vec(),
        Some("report.html"),
        None,
        Backend::Auto,
        None,
    )
    .unwrap();
    assert_eq!(html_with_exclusions(&[]).output, plain.output);
}

#[test]
fn html_exclude_tags_apply_to_the_text_lane_too() {
    // to_text normalizes the same conversion's markdown, so the
    // exclusion is already in force; a boilerplate line leaking into
    // the plain text is the same bug the markdown pin catches.
    let owned = vec!["nav".to_string(), "footer".to_string()];
    let text = to_text_with(
        BOILERPLATE_HTML.as_bytes().to_vec(),
        Some("report.html"),
        None,
        Backend::Auto,
        None,
        ConvertOptions {
            exclude_tags: Some(&owned),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!text.output.contains("Home"));
    assert!(!text.output.contains("legal boilerplate"));
    assert!(text.output.contains("Pump overhaul"));
}

#[test]
fn html_exclude_tags_refuse_non_html_formats() {
    // An exclusion on a format with no element tree could only be
    // ignored, so it is refused, naming the argument and the resolved
    // format.
    let tags = vec!["nav".to_string()];
    let err = to_markdown_with(
        b"unit,status\nT-101,healthy\n".to_vec(),
        Some("table.csv"),
        None,
        Backend::Auto,
        None,
        ConvertOptions {
            exclude_tags: Some(&tags),
            ..Default::default()
        },
    );
    let Err(DocumentError::ExcludeTags(what)) = err else {
        panic!("a non-HTML exclusion must be refused");
    };
    assert!(what.contains("exclude_tags"), "{what}");
    assert!(what.contains("csv"), "{what}");
    // The empty list stays the identity on every format: nothing was
    // asked for, so nothing is refused.
    let none = to_markdown_with(
        b"unit,status\nT-101,healthy\n".to_vec(),
        Some("table.csv"),
        None,
        Backend::Auto,
        None,
        ConvertOptions {
            exclude_tags: Some(&[]),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(none.format, "csv");
}

/// The title of an HTML document's bytes, no char budget: the pins'
/// one-liner.
fn title_of(html: &str) -> Option<String> {
    html_title(html.as_bytes(), None)
}

#[test]
fn html_title_finds_the_document_title_from_a_path_like_document() {
    // The whole-document shape: the real `<title>` is the one in the
    // head, entities and nested markup and all.
    assert_eq!(
        title_of(
            "<!DOCTYPE html><html><head><title>Q3 <b>Results</b> &amp; \
                 &#x2014; caf&eacute;</title></head><body><p>body</p></body></html>"
        ),
        Some("Q3 Results & — café".to_string())
    );
    // Implicit head (`<title>` with no `<html>`/`<head>`), mixed-case
    // tags, and a title attribute carrying a quoted `>`.
    assert_eq!(title_of("<TITLE>Real</TITLE>"), Some("Real".to_string()));
    assert_eq!(
        title_of("<title lang=\"en\" data-x=\"a>b\">Real</title>"),
        Some("Real".to_string())
    );
}

#[test]
fn html_title_skips_every_embedded_fake_title_context() {
    // Each trap spells a fake `<title>` first; the document's own title
    // must still win. Each is a real parsing context, not a string-only
    // spelling.
    let traps = [
        "<!-- <title>fake</title> --><title>Real</title>",
        "<script>var s = \"<title>fake</title>\";</script><title>Real</title>",
        "<script><!--<script></script><title>fake</title>--></script><title>Real</title>",
        "<style>/* <title>fake</title> */</style><title>Real</title>",
        "<noscript><title>fake</title></noscript><title>Real</title>",
        "<template><title>fake</title></template><title>Real</title>",
        "<svg><title>Logo</title></svg><title>Real</title>",
        // the depth cases: a nested template / SVG fragment must not
        // end the subtree early, so the inner fake stays skipped
        "<template><template><title>fake</title></template><title>fake</title></template>\
             <title>Real</title>",
        "<svg><svg><title>Logo</title></svg><title>Logo</title></svg><title>Real</title>",
        "<svg><![CDATA[><svg>]]></svg><title>Real</title>",
        // CDATA is still text when the SVG sits inside a template:
        // its `</template>` and `<title>` spellings cannot escape it.
        "<template><svg><![CDATA[></template><title>fake</title>]]></svg></template>\
             <title>Real</title>",
        // A template nested in SVG is foreign too: its self-closing
        // spelling closes there, unlike a template in HTML content.
        "<template><svg><template/><title>fake</title></svg></template><title>Real</title>",
        // an empty self-closing `<svg/>` closes (foreign content
        // honours the spelling), so the real title after it is found
        "<svg/><title>Real</title>",
        "<svg><svg/></svg><title>Real</title>",
        // No whitespace before `/>`: the slash belongs to the unquoted
        // value, so this SVG stays open and its own title stays foreign.
        "<svg x=y/><title>Logo</title></svg><title>Real</title>",
        // the raw-text class beyond script/style/noscript: sample HTML
        // shown in a textarea (or a legacy xmp/iframe/noembed/noframes
        // block) is text, not markup
        "<textarea><title>fake</title></textarea><title>Real</title>",
        "<xmp><title>fake</title></xmp><title>Real</title>",
        // Raw text inside a template cannot close it or open a nested
        // one, even when a script string spells those tags.
        "<template><script>var s = \"</template><title>fake</title>\";</script></template>\
             <title>Real</title>",
        "<template><script>var s = \"<template>\";</script></template><title>Real</title>",
        // a fake title inside a start tag's quoted attribute value
        "<div data-x=\"<title>fake</title>\"><title>Real</title></div>",
        // Quotes in an attribute name or unquoted value do not open a
        // quoted value; nor does one after `=` in before-attribute-name.
        "<div \"><title>Real</title>",
        "<div =\"><title>Real</title>",
        "<div x=a\"><title>Real</title>",
        "</div=\"><title>Real</title>",
        "</ =x=\"><title>Real</title>",
        "<!DOCTYPE \"><title>Real</title>",
        "<div data-y='<title>x</title>'><title>Real</title></div>",
    ];
    for trap in traps {
        assert_eq!(title_of(trap), Some("Real".to_string()), "trap: {trap}");
    }
    // A doctype's quoted public identifier is NOT quote-aware at the
    // tokenizer: the spec ends the DOCTYPE token at its first `>`,
    // even inside the quotes, so the title that follows is the
    // document's.
    assert_eq!(
        title_of("<!DOCTYPE html PUBLIC '><title>fake</title>'><title>Real</title>"),
        Some("fake".to_string())
    );
    // A comment and a bogus comment are skipped whole; a title inside
    // an unterminated comment is not a title at all.
    assert_eq!(
        title_of("<!DOCTYPE html><title>Real</title>"),
        Some("Real".to_string())
    );
    assert_eq!(
        title_of("<?xml version=\"1.0\"?><title>Real</title>"),
        Some("Real".to_string())
    );
    assert_eq!(title_of("<!-- <title>fake</title>"), None);
    // The parser's abrupt close of an empty comment ends it too: a
    // `--`-only search would run `<!-->` to EOF and lose the real title.
    assert_eq!(
        title_of("<!--><title>Real</title>"),
        Some("Real".to_string())
    );
    assert_eq!(
        title_of("<!----><title>Real</title>"),
        Some("Real".to_string())
    );
    // The parse-error `--!>` spelling closes a comment too, while a
    // bogus comment ends at its first `>` even after a quote.
    assert_eq!(
        title_of("<!-- <title>fake</title> --!><title>Real</title>"),
        Some("Real".to_string())
    );
    assert_eq!(
        title_of("<!bogus \"><title>Real</title>"),
        Some("Real".to_string())
    );
    // ...and the asymmetry the parser has: a self-closing `<template/>`
    // is still an open template (HTML content ignores the spelling),
    // so the title after it is inert content, not the document's.
    assert_eq!(title_of("<template/><title>fake</title>"), None);
    // `<plaintext>` is raw text to EOF: every later title is text too,
    // including one after a literal `</plaintext>` spelling.
    assert_eq!(title_of("<plaintext><title>fake</title>"), None);
    assert_eq!(title_of("<plaintext></plaintext><title>fake</title>"), None);
}

#[test]
fn html_title_follows_foreign_context_to_where_the_document_title_is() {
    // MathML is foreign content: `<math><title>` is that element's own
    // title, not the document's, so the HTML title after it wins.
    assert_eq!(
        title_of("<math><title>math</title></math><title>Real</title>"),
        Some("Real".to_string())
    );
    // Foreign content honours a self-closing `<title/>`, so it opens no
    // RCDATA: the SVG closes, the template closes, and the title after
    // it is the document's.
    assert_eq!(
        title_of("<template><svg><title/></svg></template><title>Real</title>"),
        Some("Real".to_string())
    );
    // A `</template>` in foreign content closes its HTML template
    // ancestor (it pops through the open SVG), so the HTML title that
    // follows the breakout is the document's, not the `Real` after it.
    assert_eq!(
        title_of(
            "<template><svg><script></template><title>foreign-close</title>\
                 </script></svg></template><title>Real</title>"
        ),
        Some("foreign-close".to_string())
    );
}

#[test]
fn html_title_keeps_html_rules_under_a_foreign_integration_point() {
    // `foreignObject` is an SVG HTML integration point: `<script/>`
    // there is an open HTML script (the slash is ignored), so its text
    // runs to EOF and no title is left. This is the control that keeps
    // the foreign self-closing rule from applying too widely.
    assert_eq!(
        title_of(
            "<template><svg><foreignObject><script/></foreignObject></svg></template>\
                 <title>Real</title>"
        ),
        None
    );
    // The same spelling in SVG content proper closes the element, so
    // the template's end tag is markup again.
    assert_eq!(
        title_of("<template><svg><script/></template><title>Real</title>"),
        Some("Real".to_string())
    );
    // MathML's text integration points are HTML content too: a `<title>`
    // there is an HTML title element in the document tree, so being
    // first, it IS the document's title.
    assert_eq!(
        title_of("<math><mtext><title>fake</title></mtext></math><title>Real</title>"),
        Some("fake".to_string())
    );
    // ...and the same reading under MathML's own annotation-xml HTML
    // integration point, selected by its `encoding` attribute.
    assert_eq!(
        title_of(
            "<math><mtext><annotation-xml encoding=text/html>\
                 <title>fake</title></annotation-xml></mtext></math>\
                 <title>Real</title>"
        ),
        Some("fake".to_string())
    );
}

#[test]
fn html_title_reads_mglyph_and_malignmark_as_foreign_under_a_mathml_text_point() {
    // `mglyph`/`malignmark` are the one exception to a MathML text
    // integration point: as a direct child they are foreign elements,
    // so a self-closing `<title/>` under one closes instead of opening
    // HTML RCDATA, and the document title after it is reachable.
    for name in ["mglyph", "malignmark"] {
        let page = format!("<math><mtext><{name}><title/></mtext></math><title>Real</title>");
        assert_eq!(
            title_of(&page),
            Some("Real".to_string()),
            "exception: {name}"
        );
    }
    // Any MathML text integration point carries the exception, and a
    // non-self-closing exception's own `<title>` is a foreign element,
    // not the document's.
    assert_eq!(
        title_of("<math><mi><mglyph><title/></mi></math><title>Real</title>"),
        Some("Real".to_string())
    );
    assert_eq!(
        title_of(
            "<math><mtext><mglyph><title>fake</title></mglyph></mtext></math>\
                 <title>Real</title>"
        ),
        Some("Real".to_string())
    );
    // The control: the exception belongs to a DIRECT child. Under an
    // HTML `span` the tag is an HTML element, so its title's slash is
    // ignored and RCDATA runs to EOF: that unterminated title IS the
    // document's first title element, and its text (tags stripped)
    // reaches the real title's spelling.
    assert_eq!(
        title_of(
            "<math><mtext><span><mglyph><title/></span></mtext></math>\
                 <title>Real</title>"
        ),
        Some("Real".to_string())
    );
    // ...and once the element that took over the adjusted current node
    // is closed, the direct-child reading is back.
    assert_eq!(
        title_of(
            "<math><mtext><span>x</span><mglyph><title/></mtext></math>\
                 <title>Real</title>"
        ),
        Some("Real".to_string())
    );
    assert_eq!(
        title_of("<math><mtext><br><mglyph><title/></mtext></math><title>Real</title>"),
        Some("Real".to_string())
    );
}

#[test]
fn html_title_selects_title_elements_inside_a_select() {
    // html5ever parses a select's children with the ordinary in-body rules,
    // so a `<title>` start tag inside a `<select>` is captured whenever
    // `!in_template` and no title has been captured yet.
    assert_eq!(
        title_of("<select><title>fake</title></select><title>Real</title>"),
        Some("fake".to_string())
    );
    assert_eq!(
        title_of("<select><div><title>fake</title></div></select><title>Real</title>"),
        Some("fake".to_string())
    );
    // A self-closing title spelling is still HTML RCDATA: it runs to
    // EOF over the rest of the document, and the tags in its text are
    // stripped, leaving the real title's own text.
    assert_eq!(
        title_of("<select><title/></select><title>Real</title>"),
        Some("Real".to_string())
    );
    // A raw-text element inside the select swallows the rest of the
    // document (the `</select>` included) into its text, so no title
    // element is left at all.
    for dropped in ["style", "noscript", "iframe", "xmp", "plaintext"] {
        let page = format!("<select><{dropped}></select><title>Real</title>");
        assert_eq!(title_of(&page), None, "dropped: {dropped}");
    }
    // A script keeps its own raw text, so the `<title>` token after it
    // is captured normally; a `<title>` inside a `<template>` is
    // ignored by the template-depth check, so the title after it wins.
    assert_eq!(
        title_of("<select><script>x</script><title>fake</title></select><title>Real</title>"),
        Some("fake".to_string())
    );
    assert_eq!(
        title_of(
            "<select><template><title>fake</title></template></select>\
                 <title>Real</title>"
        ),
        Some("Real".to_string())
    );
    // The tags that would close a select are parsed as ordinary
    // elements, so a title after one is still the select's child.
    for closer in ["input", "keygen", "textarea></textarea"] {
        let page = format!("<select><{closer}><title>fake</title></select><title>Real</title>");
        assert_eq!(
            title_of(&page),
            Some("fake".to_string()),
            "closer: {closer}"
        );
    }
    assert_eq!(
        title_of("<select><select><title>fake</title></select><title>Real</title>"),
        Some("fake".to_string())
    );
}

#[test]
fn html_title_names_no_title_in_a_frameset_document() {
    // A frameset start tag that the parser accepts makes this a
    // frameset document, which can hold no title element at all --
    // not inside the frameset and not after it.
    assert_eq!(title_of("<frameset><title>fake</title></frameset>"), None);
    assert_eq!(title_of("<frameset></frameset><title>Real</title>"), None);
    assert_eq!(
        title_of("<div><frameset><title>fake</title></frameset></div><title>Real</title>"),
        None
    );
    // A template's inert content does not clear `frameset-ok`, and an
    // `<input type=hidden>` (whose insertion is the one hidden-input
    // exception that keeps the flag) does not either: both leave the
    // following `frameset` accepted, a frameset document, no title.
    assert_eq!(
        title_of("<template></template><frameset><title>fake</title></frameset>"),
        None
    );
    assert_eq!(
        title_of("<head><input type=hidden></head><frameset><title>fake</title></frameset>"),
        None
    );
    // The control: body content keeps the parser's `frameset-ok` flag
    // false, so the token is ignored whole and the title inside it is
    // an ordinary HTML title element.
    assert_eq!(
        title_of("<p>x</p><frameset><title>fake</title></frameset>"),
        Some("fake".to_string())
    );
    assert_eq!(
        title_of("<pre><frameset><title>fake</title></frameset>"),
        Some("fake".to_string())
    );
    // ...as does any start tag whose own insertion clears the flag:
    // every member of the spec's "in body" class that clears
    // `frameset-ok`, honoured by the tree builder.
    const BLOCKING: [&str; 24] = [
        "applet", "area", "body", "br", "button", "dd", "dt", "embed", "hr", "iframe", "image",
        "img", "input", "keygen", "li", "listing", "marquee", "object", "pre", "select", "table",
        "textarea", "wbr", "xmp",
    ];
    for blocking in BLOCKING {
        let page = format!("<{blocking}></{blocking}><frameset><title>fake</title></frameset>");
        assert_eq!(
            title_of(&page),
            Some("fake".to_string()),
            "blocking: {blocking}"
        );
    }
    assert_eq!(
        title_of("<svg>x</svg><frameset><title>fake</title></frameset>"),
        Some("fake".to_string())
    );
    // A foreign element is not HTML insertion and leaves the flag
    // alone. A breakout start tag is different: it is reprocessed as
    // HTML, so `img` clears the flag on that second pass.
    assert_eq!(
        title_of("<svg><input></input></svg><frameset><title>fake</title></frameset>"),
        None
    );
    assert_eq!(
        title_of("<svg><img><frameset><title>fake</title></frameset>"),
        Some("fake".to_string())
    );
    // A raw-text element's characters are inserted in the parser's
    // "text" mode, which leaves `frameset-ok` alone: `script` blocks
    // nothing, and the frameset it precedes is still accepted.
    assert_eq!(
        title_of("<head></head><script>x</script><frameset><title>fake</title></frameset>"),
        None
    );
}

#[test]
fn html_title_leaves_foreign_content_on_a_breakout_tag() {
    // `br`, `p`, and the rest of the breakout class close foreign
    // content and are reprocessed as HTML, so a document title can
    // follow one even with the foreign root still unclosed.
    assert_eq!(
        title_of("<svg><br><title>Real</title>"),
        Some("Real".to_string())
    );
    assert_eq!(
        title_of("<svg><p><title>Real</title>"),
        Some("Real".to_string())
    );
    assert_eq!(
        title_of("<svg></p><title>Real</title>"),
        Some("Real".to_string())
    );
    // An ordinary foreign child is not a breakout: its end tag keeps
    // the scan in foreign content, so the foreign title stays skipped.
    assert_eq!(
        title_of("<svg><g><title>Logo</title></g><title>Logo</title>"),
        None
    );
}

#[test]
fn html_title_end_tags_respect_html_template_barriers_and_foreign_names() {
    // An HTML template below the integration point is a barrier.
    assert_eq!(
        title_of(
            "<svg><foreignObject><template></svg><title>fake</title>\
                 </template></foreignObject></svg><title>Real</title>"
        ),
        Some("Real".to_string())
    );
    // A foreign template's own end tag closes that element, not the
    // HTML template ancestor with the same name.
    assert_eq!(
        title_of(
            "<template><svg><template></template><title>fake</title>\
                 </svg></template><title>Real</title>"
        ),
        Some("Real".to_string())
    );
    // The same collision rule applies to integration-point names:
    // MathML's title is foreign, and after its end tag the outer SVG
    // title is still HTML content, where <script/> stays raw text.
    assert_eq!(
        title_of(
            "<svg><title><math><title></title></math><script/>\
                 </title></svg><title>Real</title>"
        ),
        None
    );
    // Under the live WHATWG in-body rules for `<select>` (see the select test
    // above), `<title>` inside `<select>` is an ordinary HTML title element,
    // so the outer `</svg>` does not close it and its title is the first one.
    assert_eq!(
        title_of(
            "<svg><foreignObject><select></svg><title>fake</title>\
                 </select></foreignObject></svg><title>Real</title>"
        ),
        Some("fake".to_string())
    );
    // An HTML end tag reprocessed out of a nested non-barrier foreign subtree
    // pops the nested foreign frames above the matched HTML element so a
    // following `<title>` inside `<foreignObject>` stays HTML.
    assert_eq!(
        title_of("<svg><foreignObject><div><svg><rect></div><title>Real</title>"),
        Some("Real".to_string())
    );
    // A `</br>` end tag is reprocessed as a void `<br>` start tag and leaves
    // `<p>` open; the open `<p>` blocks `</foreignObject>`, so `<title>Foreign</title>`
    // parses in the HTML namespace as the document's first title.
    assert_eq!(
        title_of(
            "<svg><foreignObject><p>x</br></foreignObject>\
             <title>Foreign</title></svg><title>Real</title>"
        ),
        Some("Foreign".to_string())
    );
}

#[test]
fn html_title_tracks_nested_templates_exactly() {
    // The tree builder models template nesting exactly: a title after
    // all 64 nested templates closed is the document's title...
    let closed = format!(
        "{}<title>Real</title>",
        "<template>".repeat(64) + &"</template>".repeat(64)
    );
    assert_eq!(title_of(&closed), Some("Real".to_string()));
    // ...while a title inside the one still-open template is that
    // template's inert content, never the document's.
    let open = format!(
        "{}<title>fake</title>",
        "<template>".repeat(65) + &"</template>".repeat(64)
    );
    assert_eq!(title_of(&open), None);
}

#[test]
fn html_title_skips_only_whole_elements_named_like_the_skipped_ones() {
    // `<titlex>`/`<title:x>` are different tags, not the title; a bare
    // `<` in body text is text, not a tag, so scanning continues past
    // it to the real title.
    assert_eq!(
        title_of("<titlex>no</titlex><title>Real</title>"),
        Some("Real".to_string())
    );
    assert_eq!(
        title_of("<p>2 <3 and 4</p><title>Real</title>"),
        Some("Real".to_string())
    );
    assert_eq!(
        title_of("<p>2 < 3</p><title>Real</title>"),
        Some("Real".to_string())
    );
}

#[test]
fn html_title_normalizes_nul_controls_markup_and_whitespace() {
    // C0/DEL controls become spaces, nested markup is stripped, and
    // runs of Unicode whitespace collapse to one space with the ends
    // trimmed. A raw NUL never arrives as one: a title's RCDATA state
    // (and every `&#0;` spelling) turns it into U+FFFD, so a NUL can
    // never reach the output — the replacement character is a real
    // (storable) character and is kept.
    let title = title_of("<title>  Q3\u{0}\u{1}\u{7f}\r\n\t  Results  </title>")
        .expect("the control-bearing title still has text");
    assert_eq!(title, "Q3\u{fffd} Results");
    assert!(!title.contains('\u{0}'));
    // A numeric CR reference decodes to a control character too, so the
    // sanitization runs after the entity decode.
    assert_eq!(title_of("<title>a&#13;b</title>"), Some("a b".to_string()));
    // Raw lone CR and CRLF are whitespace too, not only an entity-decoded CR.
    assert_eq!(
        title_of("<title>a\rb\r\nc</title>"),
        Some("a b c".to_string())
    );
    // A non-breaking space is Unicode whitespace: collapsed, not kept.
    assert_eq!(title_of("<title>a&nbsp;b</title>"), Some("a b".to_string()));
}

#[test]
fn html_title_returns_none_for_empty_and_titleless_documents() {
    for empty in [
        "<title></title>",
        "<title/>",
        "<title>   </title>",
        "<html><head></head><body>no title</body></html>",
        "",
        // an unterminated start tag is not an element (the parser
        // drops it), so it yields no title
        "<title",
    ] {
        assert_eq!(title_of(empty), None, "document: {empty:?}");
    }
    // A title of nothing but a NUL and a control is not empty: the NUL
    // arrives as a replacement character, a real character.
    assert_eq!(
        title_of("<title>\u{0}\u{1}</title>"),
        Some("\u{fffd}".to_string())
    );
}

#[test]
fn html_title_takes_the_first_element_and_runs_to_eof_when_unclosed() {
    assert_eq!(
        title_of("<title>First</title><title>Second</title>"),
        Some("First".to_string())
    );
    assert_eq!(title_of("<title>Open"), Some("Open".to_string()));
    // EOF inside nested markup drops that unterminated tag rather than
    // leaking its spelling into the normalized title.
    assert_eq!(title_of("<title>before <b"), Some("before".to_string()));
    // An RCDATA end tag needs a name boundary: `</titlex>` does not
    // close the element, so the text runs on to `</title>` (with the
    // tag syntax stripped, like any other nested markup).
    assert_eq!(
        title_of("<title>Open</titlex>still</title>"),
        Some("Openstill".to_string())
    );
    assert_eq!(
        title_of("<title>a</title ><title>b</title>"),
        Some("a".to_string())
    );
}

#[test]
fn html_title_truncates_at_a_codepoint_budget() {
    let html = "<title>Quarterly Results</title>";
    assert_eq!(
        html_title(html.as_bytes(), Some(9)),
        Some("Quarterly".to_string())
    );
    // a cut that would leave a trailing space trims it
    assert_eq!(
        html_title(html.as_bytes(), Some(10)),
        Some("Quarterly".to_string())
    );
    // multibyte codepoints truncate on their own boundary, never
    // splitting a character
    let japanese = "<title>日本語のテキスト</title>";
    assert_eq!(
        html_title(japanese.as_bytes(), Some(3)),
        Some("日本語".to_string())
    );
    // Markup stripping and entity decoding precede the budget.
    assert_eq!(
        html_title("<title>Q3 <b>Results</b></title>".as_bytes(), Some(10)),
        Some("Q3 Results".to_string())
    );
    assert_eq!(
        html_title("<title>&amp;x</title>".as_bytes(), Some(1)),
        Some("&".to_string())
    );
    // a budget past the title changes nothing; zero admits nothing
    assert_eq!(
        html_title(html.as_bytes(), Some(99)),
        Some("Quarterly Results".to_string())
    );
    assert_eq!(html_title(html.as_bytes(), Some(0)), None);
}

#[test]
fn html_title_decodes_unlabeled_and_explicit_utf8_and_strips_bom() {
    // Unlabeled non-UTF-8 bytes fall back to chardetng (Windows-1252 here).
    let mut unlabeled = b"<title>caf\xe9".to_vec();
    unlabeled.extend_from_slice(b"</title>");
    assert_eq!(html_title(&unlabeled, None), Some("café".to_string()));
    // An explicit UTF-8 BOM or `<meta charset=utf-8>` pins UTF-8 so invalid
    // byte sequences decode lossily to U+FFFD rather than guessing a legacy
    // encoding.
    let mut bom_invalid = b"\xef\xbb\xbf".to_vec();
    bom_invalid.extend_from_slice(&unlabeled);
    assert_eq!(
        html_title(&bom_invalid, None),
        Some("caf\u{fffd}".to_string())
    );
    let mut meta_invalid = b"<meta charset=utf-8>".to_vec();
    meta_invalid.extend_from_slice(&unlabeled);
    assert_eq!(
        html_title(&meta_invalid, None),
        Some("caf\u{fffd}".to_string())
    );
    // A BOM is an encoding signature, not title text.
    let mut bom = b"\xef\xbb\xbf".to_vec();
    bom.extend_from_slice(b"<title>Real</title>");
    assert_eq!(html_title(&bom, None), Some("Real".to_string()));
}

fn encode_utf16_with_bom(text: &str, little_endian: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + text.len() * 2);
    out.extend_from_slice(if little_endian {
        &[0xFF, 0xFE]
    } else {
        &[0xFE, 0xFF]
    });
    for unit in text.encode_utf16() {
        let pair = if little_endian {
            unit.to_le_bytes()
        } else {
            unit.to_be_bytes()
        };
        out.extend_from_slice(&pair);
    }
    out
}

#[test]
fn html_auto_encoding_bom_tiers_and_utf16_sniffing() {
    let page = "<!DOCTYPE html><html><head><title>Café 日本語</title></head>\
                    <body><h1>Résumé</h1><p>Naïve façade</p></body></html>";
    for (label, bytes) in [
        ("utf8-bom", {
            let mut v = vec![0xEF, 0xBB, 0xBF];
            v.extend_from_slice(page.as_bytes());
            v
        }),
        ("utf16le-bom", encode_utf16_with_bom(page, true)),
        ("utf16be-bom", encode_utf16_with_bom(page, false)),
    ] {
        assert_eq!(sniff(&bytes), Some("html"), "{label}: sniff");
        // Extensionless and `.txt` routing both resolve via content marker.
        let md = to_markdown(bytes.clone(), None, None, Backend::Auto, None).unwrap();
        assert_eq!(md.format, "html", "{label}: extensionless format");
        assert!(md.output.contains("Résumé"), "{label}: md heading");
        assert!(md.output.contains("Naïve façade"), "{label}: md body");
        let txt = to_text(bytes.clone(), Some("notes.txt"), None, Backend::Auto, None).unwrap();
        assert_eq!(txt.format, "html", "{label}: .txt format");
        assert!(txt.output.contains("Naïve façade"), "{label}: text body");
        assert_eq!(
            html_title(&bytes, None).as_deref(),
            Some("Café 日本語"),
            "{label}: html_title"
        );
        let extracted = html_extract(bytes.clone(), None, ConvertOptions::default()).unwrap();
        assert_eq!(
            extracted.title.as_deref(),
            Some("Café 日本語"),
            "{label}: html_extract title"
        );
        assert!(
            extracted.markdown.contains("Naïve façade"),
            "{label}: html_extract md"
        );
        let report = document_structure(
            bytes,
            None,
            None,
            Backend::Auto,
            &StructureOptions::default(),
        )
        .unwrap();
        assert_eq!(report.format, "html", "{label}: structure format");
        let StructurePayload::Html(structure) = report.payload else {
            panic!("{label}: expected HtmlStructure");
        };
        assert!(
            structure
                .nodes
                .iter()
                .any(|n| n.text.as_deref().is_some_and(|t| t.contains("Résumé"))),
            "{label}: structure heading"
        );
    }

    // UTF-16 XHTML with <?xml ...?> prologue sniffs as HTML.
    let xhtml =
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n<!DOCTYPE html><html><body>hi</body></html>";
    assert_eq!(sniff(&encode_utf16_with_bom(xhtml, true)), Some("html"));
    assert_eq!(sniff(&encode_utf16_with_bom(xhtml, false)), Some("html"));

    // UTF-16 fragment without doctype/<html> preserves the no-fragment rule.
    assert_eq!(
        sniff(&encode_utf16_with_bom("<div>fragment</div>", true)),
        None
    );
    assert_eq!(
        sniff(&encode_utf16_with_bom("<div>fragment</div>", false)),
        None
    );

    // BOM overrides a conflicting <meta charset>.
    let mut bom_vs_meta = vec![0xEF, 0xBB, 0xBF];
    bom_vs_meta.extend_from_slice(
            "<html><head><meta charset=\"windows-1252\"><title>Café</title></head><body><p>Café</p></body></html>"
                .as_bytes(),
        );
    assert_eq!(html_title(&bom_vs_meta, None).as_deref(), Some("Café"));
    let extracted = html_extract(bom_vs_meta, None, ConvertOptions::default()).unwrap();
    assert_eq!(extracted.title.as_deref(), Some("Café"));
    assert!(extracted.markdown.contains("Café"));
}

#[test]
fn html_auto_encoding_meta_prescan_and_whatwg_rules() {
    // 1. Double-quoted windows-1252.
    let win1252 = b"<html><head><meta charset=\"windows-1252\"><title>Caf\xe9 \x80</title></head><body><p>Caf\xe9 \x80</p></body></html>";
    let ext = html_extract(win1252.to_vec(), None, ConvertOptions::default()).unwrap();
    assert_eq!(ext.title.as_deref(), Some("Café €"));
    assert!(ext.markdown.contains("Café €"));

    // 2. Single-quoted shift_jis.
    let (sjis_word, _, _) = encoding_rs::SHIFT_JIS.encode("日本語テスト");
    let mut sjis = b"<html><head><meta charset='shift_jis'><title>".to_vec();
    sjis.extend_from_slice(&sjis_word);
    sjis.extend_from_slice(b"</title></head><body><p>");
    sjis.extend_from_slice(&sjis_word);
    sjis.extend_from_slice(b"</p></body></html>");
    let ext = html_extract(sjis, None, ConvertOptions::default()).unwrap();
    assert_eq!(ext.title.as_deref(), Some("日本語テスト"));
    assert!(ext.markdown.contains("日本語テスト"));

    // 3. http-equiv="Content-Type" with GBK.
    let (gbk_word, _, _) = encoding_rs::GBK.encode("简体中文");
    let mut gbk =
        b"<html><head><meta http-equiv=\"Content-Type\" content=\"text/html; charset=gbk\"><title>"
            .to_vec();
    gbk.extend_from_slice(&gbk_word);
    gbk.extend_from_slice(b"</title></head><body><p>");
    gbk.extend_from_slice(&gbk_word);
    gbk.extend_from_slice(b"</p></body></html>");
    let ext = html_extract(gbk, None, ConvertOptions::default()).unwrap();
    assert_eq!(ext.title.as_deref(), Some("简体中文"));
    assert!(ext.markdown.contains("简体中文"));

    // 4. Unquoted EUC-KR.
    let (euckr_word, _, _) = encoding_rs::EUC_KR.encode("한국어");
    let mut euckr = b"<html><head><meta charset=euc-kr><title>".to_vec();
    euckr.extend_from_slice(&euckr_word);
    euckr.extend_from_slice(b"</title></head><body><p>");
    euckr.extend_from_slice(&euckr_word);
    euckr.extend_from_slice(b"</p></body></html>");
    let ext = html_extract(euckr, None, ConvertOptions::default()).unwrap();
    assert_eq!(ext.title.as_deref(), Some("한국어"));
    assert!(ext.markdown.contains("한국어"));

    // 5. Commented-out <meta> (plus short forms <!--> and <!--->) is ignored.
    let commented = "<!--><!---><!-- <meta charset=\"shift_jis\"> --><title>Café</title>";
    assert_eq!(
        html_title(commented.as_bytes(), None).as_deref(),
        Some("Café")
    );

    // 6. <meta> inside an attribute value of an earlier tag is ignored.
    let in_attr =
        "<html data-x=\"<meta charset='shift_jis'>\"><head><title>Café</title></head></html>";
    assert_eq!(
        html_title(in_attr.as_bytes(), None).as_deref(),
        Some("Café")
    );

    // 7. Duplicate attributes follow WHATWG (first wins).
    let dup_charset =
        b"<meta charset=\"windows-1252\" charset=\"shift_jis\"><title>Caf\xe9</title>";
    assert_eq!(html_title(dup_charset, None).as_deref(), Some("Café"));
    let dup_pragma = b"<meta http-equiv=\"refresh\" http-equiv=\"content-type\" content=\"text/html; charset=shift_jis\"><title>Caf\xc3\xa9</title>";
    assert_eq!(html_title(dup_pragma, None).as_deref(), Some("Café"));

    // 8. <meta> past the 1,024-byte prescan boundary is ignored, both after
    // a comment and at the exact comment-free unquoted-value truncation
    // boundary (`>` at offset 1,023 honored vs offset 1,024 ignored).
    let mut late_meta = b"<html><head><!-- ".to_vec();
    late_meta.resize(1030, b'x');
    late_meta.extend_from_slice(b" --><meta charset=\"windows-1252\"><title>");
    late_meta.extend_from_slice("Café".as_bytes());
    late_meta.extend_from_slice(b"</title></head></html>");
    assert_eq!(html_title(&late_meta, None).as_deref(), Some("Café"));

    let meta_tag = b"<meta charset=windows-1252>";
    let lead = b"<html><head>";
    let tail = "<title>Café</title></head><body><p>Café</p></body></html>".as_bytes();

    let mut at_1023 = lead.to_vec();
    at_1023.resize(HTML_META_PRESCAN_BYTES - meta_tag.len(), b' ');
    at_1023.extend_from_slice(meta_tag);
    assert_eq!(at_1023[HTML_META_PRESCAN_BYTES - 1], b'>');
    at_1023.extend_from_slice(tail);
    assert_eq!(html_title(&at_1023, None).as_deref(), Some("CafÃ©"));

    let mut at_1024 = lead.to_vec();
    at_1024.resize(HTML_META_PRESCAN_BYTES + 1 - meta_tag.len(), b' ');
    at_1024.extend_from_slice(meta_tag);
    assert_eq!(at_1024[HTML_META_PRESCAN_BYTES], b'>');
    at_1024.extend_from_slice(tail);
    assert_eq!(html_title(&at_1024, None).as_deref(), Some("Café"));

    // 8b. Tier 2 (<meta>) outranks tier 3 (valid UTF-8): valid UTF-8 `Café`
    // declaring windows-1252 decodes as `CafÃ©`, while a UTF-8 BOM (tier 1)
    // overrides it back to `Café`.
    let mislabeled_utf8 = "<html><head><meta charset=\"windows-1252\"><title>Café</title></head><body><p>Café</p></body></html>";
    let ext = html_extract(
        mislabeled_utf8.as_bytes().to_vec(),
        None,
        ConvertOptions::default(),
    )
    .unwrap();
    assert_eq!(ext.title.as_deref(), Some("CafÃ©"));
    assert!(ext.markdown.contains("CafÃ©"));

    let mut mislabeled_with_bom = vec![0xEF, 0xBB, 0xBF];
    mislabeled_with_bom.extend_from_slice(mislabeled_utf8.as_bytes());
    let ext_bom = html_extract(mislabeled_with_bom, None, ConvertOptions::default()).unwrap();
    assert_eq!(ext_bom.title.as_deref(), Some("Café"));
    assert!(ext_bom.markdown.contains("Café"));

    // 9. WHATWG remapping: <meta charset="utf-16"> on ASCII-compatible UTF-8 -> UTF-8.
    let meta_utf16 = "<html><head><meta charset=\"utf-16\"><title>Café</title></head></html>";
    assert_eq!(
        html_title(meta_utf16.as_bytes(), None).as_deref(),
        Some("Café")
    );

    // 10. WHATWG remapping: <meta charset="x-user-defined"> -> Windows-1252.
    let x_user_defined = b"<meta charset=\"x-user-defined\"><title>Caf\xe9 \x80</title>";
    assert_eq!(html_title(x_user_defined, None).as_deref(), Some("Café €"));

    // 11. REPLACEMENT encoding (<meta charset="hz-gb-2312">) is ignored instead
    // of erasing the entire document into U+FFFD.
    let replacement_meta = "<html><head><meta charset=\"hz-gb-2312\"><title>Readable Title</title></head><body><p>Body text</p></body></html>";
    let ext = html_extract(
        replacement_meta.as_bytes().to_vec(),
        None,
        ConvertOptions::default(),
    )
    .unwrap();
    assert_eq!(ext.title.as_deref(), Some("Readable Title"));
    assert!(ext.markdown.contains("Body text"));
}

#[test]
fn html_auto_encoding_utf8_fast_path_and_bounded_chardetng_fallback() {
    // Valid UTF-8 (unlabeled, with BOM, or with `<meta charset="utf-8">`)
    // borrows zero-copy.
    let utf8 = "<html><head><title>Café 日本語</title></head></html>";
    assert!(matches!(html_text(utf8.as_bytes()), Cow::Borrowed(_)));
    let mut utf8_bom = vec![0xEF, 0xBB, 0xBF];
    utf8_bom.extend_from_slice(utf8.as_bytes());
    assert!(matches!(html_text(&utf8_bom), Cow::Borrowed(_)));
    let utf8_meta = "<html><head><meta charset=\"utf-8\"><title>Café 日本語</title></head></html>";
    assert!(matches!(html_text(utf8_meta.as_bytes()), Cow::Borrowed(_)));

    // Valid ASCII/UTF-8 containing ESC (\x1b) stays untouched as UTF-8.
    let with_esc = b"<html><body><p>Before \x1b$B test</p></body></html>";
    let decoded = html_text(with_esc);
    assert!(matches!(decoded, Cow::Borrowed(_)));
    assert!(decoded.contains("\x1b$B"));

    // Unlabeled Shift_JIS after >64 KiB of ASCII <head> padding is still
    // detected via the non-ASCII-anchored sample window.
    let (sjis_body, _, _) =
        encoding_rs::SHIFT_JIS.encode("日本語の文章と漢字かな交じり文のテストです。");
    let mut padded_sjis = b"<!DOCTYPE html><html><head><style>".to_vec();
    padded_sjis.resize(70 * 1024, b' ');
    padded_sjis.extend_from_slice(b"</style><title>");
    padded_sjis.extend_from_slice(&sjis_body);
    padded_sjis.extend_from_slice(b"</title></head><body><p>");
    padded_sjis.extend_from_slice(&sjis_body);
    padded_sjis.extend_from_slice(b"</p></body></html>");
    let ext = html_extract(padded_sjis, None, ConvertOptions::default()).unwrap();
    assert_eq!(
        ext.title.as_deref(),
        Some("日本語の文章と漢字かな交じり文のテストです。")
    );
    assert!(
        ext.markdown
            .contains("日本語の文章と漢字かな交じり文のテストです。")
    );

    // Unlabeled Windows-1252 after >64 KiB of ASCII <head> padding.
    let mut padded_win1252 = b"<!DOCTYPE html><html><head><style>".to_vec();
    padded_win1252.resize(70 * 1024, b' ');
    padded_win1252.extend_from_slice(
        b"</style><title>R\xe9sum\xe9</title></head><body><p>Caf\xe9 na\xefve</p></body></html>",
    );
    let ext = html_extract(padded_win1252, None, ConvertOptions::default()).unwrap();
    assert_eq!(ext.title.as_deref(), Some("Résumé"));
    assert!(ext.markdown.contains("Café naïve"));
}

#[test]
fn html_auto_encoding_truncated_chardetng_sample_preserves_multibyte_encoding() {
    // When unlabeled multi-byte HTML exceeds the 64 KiB fallback window, the
    // arithmetic cap can land inside a 2-byte character (triggered here by a
    // single ASCII byte inside the body after `<p>`). Passing `last = true`
    // for a truncated prefix disqualifies the true codec at the dangling lead
    // byte and silently produces mojibake.
    let fixtures: &[(&'static encoding_rs::Encoding, &str)] = &[
        (encoding_rs::SHIFT_JIS, "日本語のテキストです。"),
        (encoding_rs::GBK, "中文文本测试内容。"),
    ];
    for &(encoding, unit) in fixtures {
        let (unit_bytes, _, had_errors) = encoding.encode(unit);
        assert!(!had_errors);
        let repeats = (64 * 1024 / unit_bytes.len()) + 8;
        for mid_ascii in [&b""[..], &b"x"[..]] {
            let mut raw = b"<html><body><p>".to_vec();
            raw.extend_from_slice(&unit_bytes);
            raw.extend_from_slice(mid_ascii);
            for _ in 0..repeats {
                raw.extend_from_slice(&unit_bytes);
            }
            raw.extend_from_slice(b"</p></body></html>");
            let expected_body = format!(
                "{unit}{}{}",
                std::str::from_utf8(mid_ascii).unwrap(),
                unit.repeat(repeats)
            );

            let decoded = html_text(&raw);
            assert_eq!(
                decoded,
                format!("<html><body><p>{expected_body}</p></body></html>"),
                "{} (mid_ascii={:?}) was corrupted by truncated sample",
                encoding.name(),
                mid_ascii
            );
            let ext = html_extract(raw, None, ConvertOptions::default()).unwrap();
            assert!(
                ext.markdown.contains(&expected_body),
                "{} (mid_ascii={:?}) html_extract lost or corrupted text",
                encoding.name(),
                mid_ascii
            );
        }
    }
}

#[test]
fn html_auto_encoding_preserves_binary_refusal_and_max_bytes() {
    // Binary DOCX bytes forced as HTML still hit the binary-input refusal.
    let docx = write_docx_bytes();
    let err = to_markdown(docx.clone(), None, Some("html"), Backend::Auto, None)
        .unwrap_err()
        .to_string();
    assert!(err.contains("binary data"), "unexpected error: {err}");
    let err = html_extract(docx, None, ConvertOptions::default())
        .unwrap_err()
        .to_string();
    assert!(err.contains("binary data"), "unexpected error: {err}");

    // max_bytes is enforced before decoding runs.
    let sjis = b"<html><head><meta charset='shift_jis'></head><body><p>abcdef</p></body></html>";
    let err = html_extract(
        sjis.to_vec(),
        None,
        ConvertOptions {
            max_bytes: Some(16),
            ..Default::default()
        },
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("ceiling"), "unexpected error: {err}");
}

#[test]
fn html_title_feeds_in_bounded_chunks_and_survives_an_adversarial_title() {
    // A title spanning many feed chunks is captured whole: the
    // tokenizer suspends and resumes across the chunk boundaries.
    let tail = "x".repeat(FEED_CHUNK * 2);
    let page = format!("<html><head><title>head-part {tail}</title></head></html>");
    assert_eq!(
        html_title(page.as_bytes(), None),
        Some(format!("head-part {tail}"))
    );
    // An adversarial multi-megabyte unclosed title is linear and
    // bounded: the parse accumulates only the title's own text (the
    // answer's size), never the rest of the document, and the codepoint
    // budget truncates it.
    let mut big = String::from("<title>");
    big.push_str(&"more text ".repeat(200_000));
    assert_eq!(
        html_title(big.as_bytes(), Some(4)),
        Some("more".to_string())
    );
}

#[test]
fn html_title_resumes_rcdata_tokens_at_chunk_boundaries() {
    // Put the first byte of each sensitive sequence in the last byte of
    // the first feed. The tokenizer must resume the sequence rather than
    // dropping it or treating a partial spelling as literal text.
    let prefix = "<title>";
    let padding = "x".repeat(FEED_CHUNK - prefix.len() - 1);
    for (suffix, expected_suffix) in [
        ("", ""),
        ("&amp;tail", "&tail"),
        ("\r\nnext", " next"),
        ("étail", "étail"),
        ("</titlex>still", "still"),
    ] {
        let page = format!("<title>{padding}{suffix}</title>");
        assert_eq!(
            html_title(page.as_bytes(), None),
            Some(format!("{padding}{expected_suffix}")),
            "suffix: {suffix:?}"
        );
    }
}

#[test]
fn html_title_resumes_a_script_suspension_at_a_chunk_boundary() {
    // A script end tag returns TokenizerResult::Script, not Done. Split
    // that tag across feeds to pin both resumptions on the real path.
    let prefix = "<script>";
    let padding = "x".repeat(FEED_CHUNK - prefix.len() - 1);
    let page = format!("<script>{padding}</script><title>Real</title>");
    assert_eq!(html_title(page.as_bytes(), None), Some("Real".to_string()));
}

#[test]
fn html_title_keeps_a_zwnbsp_at_a_feed_chunk_boundary() {
    // Each bounded feed is its own `BufferQueue`, and the tokenizer's
    // BOM discard is a stream-once rule it re-applies at the head of
    // EVERY queue it is handed. So a U+FEFF is title text wherever it
    // sits: the BOM policy already ran, once, in `html_text`.
    let padding = "x".repeat(FEED_CHUNK);
    for shift in [0usize, 1, 2] {
        let pad = &padding[..padding.len() - shift];
        let page = format!("<title>{pad}\u{feff}tail</title>");
        assert_eq!(
            html_title(page.as_bytes(), None),
            Some(format!("{pad}\u{feff}tail")),
            "shift: {shift}"
        );
    }
    // A dropped U+FEFF also moves tree construction: as a body
    // character token it clears `frameset-ok`, so losing the one at a
    // pre-capture feed's head would accept the frameset and erase the
    // title that follows it.
    assert_eq!(
        title_of("<x>\u{feff}<frameset><title>fake</title></frameset>"),
        Some("fake".to_string())
    );
}

/// The eager pipeline [`html_title`]'s streaming scan must agree with:
/// decode the whole document, then scan the decoded text.
fn eager_title(bytes: &[u8], max_chars: Option<usize>) -> Option<String> {
    let html = html_text(bytes);
    html_title_from_str(&html, max_chars)
}

/// Title parity without dumping a document-sized title into the failure
/// message: report both lengths and where they first diverge.
fn assert_title_parity(bytes: &[u8], max_chars: Option<usize>, label: &str) {
    let streamed = html_title(bytes, max_chars);
    let eager = eager_title(bytes, max_chars);
    if streamed == eager {
        return;
    }
    let length = |title: &Option<String>| title.as_ref().map_or(0, String::len);
    let at = streamed
        .as_deref()
        .unwrap_or_default()
        .bytes()
        .zip(eager.as_deref().unwrap_or_default().bytes())
        .position(|(streamed, eager)| streamed != eager)
        .unwrap_or_else(|| length(&streamed).min(length(&eager)));
    panic!(
        "{label}: the streaming scan ({} bytes) disagreed with a whole-document \
             decode ({} bytes) at byte {at}",
        length(&streamed),
        length(&eager)
    );
}

#[test]
fn streaming_title_scan_agrees_with_a_whole_document_decode() {
    // A transcoded document is decoded in bounded slices and scanned as it
    // arrives, so the answer must be exactly the whole-document answer: no
    // decode-slice boundary may change it, and the title must be complete
    // even when it refills the decoder's output buffer many times.
    fn encode(encoding: &'static Encoding, text: &str, bom: &[u8]) -> Vec<u8> {
        let (body, _, _) = encoding.encode(text);
        let mut out = bom.to_vec();
        out.extend_from_slice(&body);
        out
    }
    fn page(head_prefix: &str, title: &str, tail: &str) -> String {
        format!("<html><head>{head_prefix}<title>{title}</title></head>{tail}")
    }

    // A one-word title pins the exact answer; the longer repeats drive the
    // same title across many decode slices and output-buffer refills.
    let utf8_word = "Quarterly &amp; <i>annual</i> café 日本語 ";
    let utf8_one_word = encode_utf16_with_bom(&page("", utf8_word, ""), true);
    assert_title_parity(&utf8_one_word, None, "utf16 one word");
    assert_eq!(
        html_title(&utf8_one_word, None).as_deref(),
        Some("Quarterly & annual café 日本語")
    );

    for count in [0usize, 3, 900, 3_000] {
        let title = utf8_word.repeat(1 + count / utf8_word.len());
        let utf8_page = page("", &title, "<body><p>body text</p></body></html>");
        assert_title_parity(utf8_page.as_bytes(), None, &format!("utf8 count={count}"));

        for little_endian in [true, false] {
            let utf16 = encode_utf16_with_bom(&utf8_page, little_endian);
            let label = format!("utf16 little_endian={little_endian} count={count}");
            assert_title_parity(&utf16, None, &label);
            assert_title_parity(&utf16, Some(9), &format!("{label} budget=9"));
        }

        // A legacy encoding declared by <meta>: its non-ASCII bytes decode
        // threefold, so a long title refills the bounded output buffer with
        // a partial character run each round.
        let legacy_word = "Résumé &amp; café “naïve” façade ";
        let legacy_title = legacy_word.repeat(1 + count / legacy_word.len());
        for (label, encoding, head_prefix) in [
            (
                "windows-1252",
                encoding_rs::WINDOWS_1252,
                "<meta charset=\"windows-1252\">",
            ),
            (
                "shift_jis",
                encoding_rs::SHIFT_JIS,
                "<meta charset='shift_jis'>",
            ),
        ] {
            let legacy = encode(
                encoding,
                &page(
                    head_prefix,
                    &legacy_title,
                    "<body><p>body text</p></body></html>",
                ),
                b"",
            );
            assert_title_parity(&legacy, None, &format!("{label} count={count}"));
        }
    }

    // The unlabeled fallback tiers: `chardetng` guessing a legacy encoding,
    // and malformed bytes the selected UTF-8 decoder must replace.
    let guessed = encode(
        encoding_rs::WINDOWS_1252,
        &page("", "Résumé café", "<body><p>naïve façade</p></body></html>"),
        b"",
    );
    assert_title_parity(&guessed, None, "chardetng fallback");
    assert_eq!(html_title(&guessed, None).as_deref(), Some("Résumé café"));

    let malformed = b"<meta charset=utf-8><title>caf\xe9 tail</title>".to_vec();
    assert_title_parity(&malformed, None, "malformed utf-8");
    assert_eq!(
        html_title(&malformed, None).as_deref(),
        Some("caf\u{fffd} tail")
    );

    // A title that never closes streams to EOF: the answer is the whole run
    // of title text, so nothing may be dropped at a slice boundary.
    let unclosed_text = "続きの文章です。".repeat(8_000);
    let unclosed = encode(
        encoding_rs::SHIFT_JIS,
        &format!("<meta charset=shift_jis><title>{unclosed_text}"),
        b"",
    );
    assert_title_parity(&unclosed, None, "unclosed shift_jis title");
}

#[test]
fn streaming_title_decode_resumes_split_codepoints_and_flushes_malformed_eof() {
    // The high surrogate is the final code unit in the first input slice;
    // its low surrogate arrives in the next. Both UTF-16 endiannesses must
    // resume the pair rather than emitting two replacement characters.
    let prefix = "<title>";
    let padding = "x".repeat((FEED_CHUNK - 2) / 2 - prefix.len());
    let expected = format!("{padding}😀tail");
    let page = format!("{prefix}{expected}</title>");
    for little_endian in [true, false] {
        let bytes = encode_utf16_with_bom(&page, little_endian);
        assert_title_parity(
            &bytes,
            None,
            &format!("split utf16 surrogate, little_endian={little_endian}"),
        );
        assert_eq!(html_title(&bytes, None).as_deref(), Some(expected.as_str()));
    }

    // A Shift_JIS lead byte at the end of one input slice likewise resumes
    // with its trail byte in the next, after an explicit meta declaration.
    let head = b"<meta charset=shift_jis><title>";
    let (japanese, _, _) = encoding_rs::SHIFT_JIS.encode("日本tail");
    let mut split_sjis = head.to_vec();
    split_sjis.resize(FEED_CHUNK - 1, b'x');
    split_sjis.extend_from_slice(&japanese);
    split_sjis.extend_from_slice(b"</title>");
    let expected = format!("{}日本tail", "x".repeat(FEED_CHUNK - 1 - head.len()));
    assert_title_parity(&split_sjis, None, "split shift_jis lead");
    assert_eq!(
        html_title(&split_sjis, None).as_deref(),
        Some(expected.as_str())
    );

    // The final `last = true` call must flush an incomplete code unit at
    // EOF, including when the title itself remains open.
    let mut odd_utf16 = encode_utf16_with_bom("<title>café", true);
    odd_utf16.pop();
    assert_title_parity(&odd_utf16, None, "odd utf16 byte at eof");
    assert_eq!(html_title(&odd_utf16, None).as_deref(), Some("caf\u{fffd}"));
}

/// `exclude_tags` as the owned vector a `ConvertOptions` borrows.
fn owned_tags(tags: &[&str]) -> Vec<String> {
    tags.iter().map(|tag| (*tag).to_string()).collect()
}

#[test]
fn html_extract_fuses_the_title_and_the_exclusion_markdown() {
    // The fused pass answers exactly the pair its two constituents would
    // answer separately: the standalone scanner's title and the
    // conversion pair's exclusion markdown, from one byte vector.
    let excluded = owned_tags(&["nav", "aside", "footer", "script", "style", "noscript"]);
    let extracted = html_extract(
        BOILERPLATE_HTML.as_bytes().to_vec(),
        None,
        ConvertOptions {
            exclude_tags: Some(&excluded),
            ..Default::default()
        },
    )
    .unwrap();

    assert_eq!(
        extracted.title,
        html_title(BOILERPLATE_HTML.as_bytes(), None)
    );
    assert_eq!(extracted.title.as_deref(), Some("Quarterly report"));
    assert_eq!(
        extracted.markdown,
        html_with_exclusions(&["nav", "aside", "footer", "script", "style", "noscript"]).output
    );
    assert!(extracted.markdown.contains("# Pump overhaul"));
    assert!(!extracted.markdown.contains("legal boilerplate"));
}

#[test]
fn html_extract_takes_the_title_before_the_exclusions_run() {
    // Excluding `head`/`title` drops the whole head from the markdown,
    // so a title read after the exclusion would come back None. The
    // raw-HTML scan runs first, so the title survives while its element
    // is gone from the body.
    let excluded = owned_tags(&["head", "title", "style"]);
    let extracted = html_extract(
        BOILERPLATE_HTML.as_bytes().to_vec(),
        None,
        ConvertOptions {
            exclude_tags: Some(&excluded),
            ..Default::default()
        },
    )
    .unwrap();

    assert_eq!(extracted.title.as_deref(), Some("Quarterly report"));
    assert!(
        !extracted.markdown.contains("Quarterly report"),
        "the excluded head leaked into the body: {:?}",
        extracted.markdown
    );
}

#[test]
fn html_extract_emits_no_frontmatter_and_keeps_a_body_horizontal_rule() {
    // `extract_metadata: false` keeps the page's `<title>` out of the
    // output (it is `.title`, not body content), so no YAML block opens;
    // and a body that legitimately OPENS with a rule keeps it: the
    // leading `---` is the `<hr>`'s own markdown, not frontmatter to
    // strip.
    let page = "<html><head><title>Quarterly report</title></head>\
                    <body><hr><p>Body text</p></body></html>";
    let extracted =
        html_extract(page.as_bytes().to_vec(), None, ConvertOptions::default()).unwrap();

    assert_eq!(extracted.title.as_deref(), Some("Quarterly report"));
    assert!(
        extracted.markdown.starts_with("---"),
        "the body's own rule was lost: {:?}",
        extracted.markdown
    );
    assert!(
        !extracted.markdown.contains("title:"),
        "YAML frontmatter leaked into the body: {:?}",
        extracted.markdown
    );
    assert!(extracted.markdown.contains("Body text"));
}

#[test]
fn html_extract_bounds_the_title_and_enforces_the_lane_ceiling() {
    let page = BOILERPLATE_HTML.as_bytes().to_vec();
    let extracted = html_extract(page.clone(), Some(9), ConvertOptions::default()).unwrap();
    assert_eq!(extracted.title.as_deref(), Some("Quarterly"));
    assert!(extracted.markdown.contains("# Pump overhaul"));

    // The HTML lane's input ceiling is the conversion pair's, enforced
    // before either output is built.
    let what = html_extract(
        page,
        None,
        ConvertOptions {
            max_bytes: Some(16),
            ..Default::default()
        },
    )
    .unwrap_err()
    .to_string();
    assert!(what.contains("ceiling"), "{what}");
}

#[test]
fn unclosed_script_and_style_never_leak_and_non_html_contexts_stay_intact() {
    let cases = [
        ("script", "<script>", r#"var secret = "S3CR3T";"#),
        (
            "script",
            "<SCRIPT type=\"module\">",
            r#"var secret = "S3CR3T";"#,
        ),
        ("script", "<script/>", r#"var secret = "S3CR3T";"#),
        ("style", "<style>", ".S3CR3T{color:red}"),
        ("style", "<STYLE media=\"screen\">", ".S3CR3T{color:red}"),
        ("script", "<math><mtext><script>", "var S3CR3T = 1;"),
        ("style", "<math><mtext><style>", ".S3CR3T{color:red}"),
        (
            "script",
            r#"<math><annotation-xml encoding="text/html"><script>"#,
            "var S3CR3T = 1;",
        ),
        (
            "style",
            r#"<math><annotation-xml encoding="text/html"><style>"#,
            ".S3CR3T{color:red}",
        ),
        ("script", "<svg><foreignObject><script>", "var S3CR3T = 1;"),
        ("style", "<svg><foreignObject><style>", ".S3CR3T{color:red}"),
        ("script", "<template><script>", "var S3CR3T = 1;"),
        ("style", "<template><style>", ".S3CR3T{color:red}"),
    ];
    for (tag, open, payload) in cases {
        let html = format!(
            "<html><head><title>T</title></head><body><p>before</p>{open}{payload}<p>after</p></body></html>"
        );
        let md = to_markdown(
            html.as_bytes().to_vec(),
            None,
            Some("html"),
            Backend::Auto,
            None,
        )
        .unwrap()
        .output;
        assert!(
            !md.contains("S3CR3T"),
            "{open}: leaked into to_markdown: {md:?}"
        );
        assert!(
            md.contains("before"),
            "{open}: dropped preceding content: {md:?}"
        );

        let txt = to_text(
            html.as_bytes().to_vec(),
            None,
            Some("html"),
            Backend::Auto,
            None,
        )
        .unwrap()
        .output;
        assert!(
            !txt.contains("S3CR3T"),
            "{open}: leaked into to_text: {txt:?}"
        );

        let excl = [tag.to_string()];
        let extracted = html_extract(
            html.as_bytes().to_vec(),
            None,
            ConvertOptions {
                exclude_tags: Some(&excl),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(extracted.title.as_deref(), Some("T"));
        assert!(
            !extracted.markdown.contains("S3CR3T"),
            "{open}: leaked into html_extract: {:?}",
            extracted.markdown
        );

        let structure = structure_of("page.html", html.as_bytes());
        let StructurePayload::Html(doc) = structure.payload else {
            panic!("html payload expected");
        };
        assert!(
            !doc.nodes
                .iter()
                .filter_map(|n| n.text.as_deref())
                .any(|t| t.contains("S3CR3T")),
            "{open}: leaked into document_structure"
        );
    }

    // Non-rawtext contexts containing literal `<script>` must not close or
    // drop subsequent body content.
    for benign in [
        "<html><body><!-- <script> --><p>kept</p></body></html>",
        "<html><body><!--!>--><p>kept</p></body></html>",
        "<html><body><p title=\"<script>\">kept</p></body></html>",
        "<html><body><textarea><script></textarea><p>kept</p></body></html>",
        "<html><body><template><script>x</script></template><p>kept</p></body></html>",
    ] {
        let md = to_markdown(
            benign.as_bytes().to_vec(),
            None,
            Some("html"),
            Backend::Auto,
            None,
        )
        .unwrap()
        .output;
        assert!(md.contains("kept"), "{benign}: lost body content: {md:?}");
    }
}

#[test]
fn noscript_rawtext_keeps_nested_script_spelling_untouched() {
    // A `<noscript>` body is raw text: an inner `<script>` spelling is text,
    // not an open script element, so there is nothing to close at EOF.
    let html = "<noscript><script>foo</noscript><p>bar</p>";
    let closed = close_unterminated_script_or_style(html);
    assert_eq!(closed.as_ref(), html);
    assert!(matches!(closed, Cow::Borrowed(_)));
}

#[test]
fn noscript_rawtext_resumes_script_tracking_across_a_feed_boundary() {
    // The noscript end tag straddles two feeds. Its nested script spelling
    // stays text, then the real script after it is tracked and closed at EOF.
    let prefix = "<noscript><script>foo";
    let html = format!(
        "{prefix}{}</noscript><script>bar",
        "x".repeat(FEED_CHUNK - prefix.len() - 2)
    );
    assert_eq!(html.as_bytes()[FEED_CHUNK - 2..FEED_CHUNK], *b"</");
    assert_eq!(
        close_unterminated_script_or_style(&html).as_ref(),
        format!("{html}</script>")
    );
}

#[test]
fn unterminated_rawtext_closes_at_every_feed_boundary_shift() {
    // The scanner hands the tokenizer bounded FEED_CHUNK slices, so an open
    // tag, its raw text, and an end tag can each straddle a feed boundary.
    // Every placement must reach the whole-buffer answer: close an
    // unterminated raw-text element at EOF, leave a terminated one alone,
    // and never split a character.
    for shift in 0..=12usize {
        let pad = "x".repeat(FEED_CHUNK - 8 - shift);
        let unterminated = format!("{pad}<script>var secret = 1;");
        assert_eq!(
            close_unterminated_script_or_style(&unterminated).as_ref(),
            format!("{unterminated}</script>"),
            "open tag at feed boundary -{shift}"
        );
        let terminated = format!("{pad}<script>var secret = 1;</script>");
        let untouched = close_unterminated_script_or_style(&terminated);
        assert_eq!(untouched.as_ref(), terminated, "shift {shift}");
        assert!(
            matches!(untouched, Cow::Borrowed(_)),
            "a closed element needs no owned copy (shift {shift})"
        );
        let unterminated = format!("{pad}<style>.a{{color:red}}");
        assert_eq!(
            close_unterminated_script_or_style(&unterminated).as_ref(),
            format!("{unterminated}</style>"),
            "style open tag at feed boundary -{shift}"
        );
    }

    // The end tag itself, starting one to eleven bytes before a boundary:
    // `</scr` + `ipt>` must still close the element (an undetected close
    // would append a second, bogus `</script>` at EOF).
    for shift in 0..=10usize {
        let payload = "x".repeat(FEED_CHUNK - 9 - shift);
        let terminated = format!("<script>{payload}</script>");
        assert_eq!(
            close_unterminated_script_or_style(&terminated).as_ref(),
            terminated,
            "end tag at feed boundary -{shift}"
        );
        let unterminated = format!("<script>{payload}");
        assert_eq!(
            close_unterminated_script_or_style(&unterminated).as_ref(),
            format!("{unterminated}</script>"),
            "same body without the end tag (shift {shift})"
        );
    }

    // A two-byte character straddling the boundary: the feed must extend to
    // the next character boundary instead of slicing it in half.
    for pad_len in [FEED_CHUNK - 1, FEED_CHUNK - 2] {
        let pad = format!("{}é", "x".repeat(pad_len));
        let terminated = format!("{pad}<script>var secret = 1;</script>");
        assert_eq!(
            close_unterminated_script_or_style(&terminated).as_ref(),
            terminated,
            "multibyte character at feed offset {pad_len}"
        );
    }

    // A fresh queue must not re-apply BOM discard at a later feed head.
    // U+FEFF makes this end-tag name differ from `script`, so the raw text
    // still runs to EOF; deleting it would close the element early.
    let open_and_partial_end = "<script>secret</scr";
    let html = format!(
        "{}{open_and_partial_end}\u{feff}ipt>still raw",
        "x".repeat(FEED_CHUNK - open_and_partial_end.len())
    );
    assert!(html.as_bytes()[FEED_CHUNK..].starts_with("\u{feff}".as_bytes()));
    assert_eq!(
        close_unterminated_script_or_style(&html).as_ref(),
        format!("{html}</script>")
    );

    // The no-candidate fast path allocates nothing at all.
    let plain = "<html><body><p>no script or style here</p></body></html>";
    assert!(matches!(
        close_unterminated_script_or_style(plain),
        Cow::Borrowed(_)
    ));
}

fn assert_eof_close_matches_reference(label: &str, html: &str, expected: &str) {
    let fast = close_unterminated_script_or_style(html);
    let reference = close_unterminated_script_or_style_reference(html);
    assert_eq!(fast.as_ref(), expected, "fast path ({label}): {html:?}");
    assert_eq!(
        reference.as_ref(),
        expected,
        "reference path ({label}): {html:?}"
    );
    assert_eq!(
        matches!(fast, Cow::Borrowed(_)),
        matches!(reference, Cow::Borrowed(_)),
        "borrow parity ({label}): {html:?}"
    );
}

#[test]
fn balanced_and_embedded_script_or_style_pages_skip_the_tokenizer_pass() {
    for page in [
        "<html><head><title>T</title><style>.a{color:red}</style></head>\
         <body><script>var s = \"<script>\";</script><style>/* c */</style></body></html>",
        "<SCRIPT type=\"module\">var s = 1;</SCRIPT >",
        "<script>x</script foo=\" > \">",
        "<style>.a{color:red}</style/>",
        "<html><body><!-- <script> --><p>kept</p><!-- <style> --></body></html>",
        "<html><body><!--!>--><p>kept</p></body></html>",
        "<html><body><p title=\"<script>\">kept</p><div data-x='<style>'></div></body></html>",
        "<html><body><textarea><script></textarea><script>x</script></body></html>",
        "<noscript><script>foo</noscript><script>x</script>",
        "<template><script>x</script></template><style>y</style>",
        "<svg><path/><script>foreign</script></svg><script>x</script>",
        "<html><body><svg><foreignObject><style>.a{}</style></foreignObject></svg></body></html>",
    ] {
        let before = script_style_tokenizer_passes();
        let closed = close_unterminated_script_or_style(page);
        assert_eq!(closed.as_ref(), page);
        assert!(matches!(closed, Cow::Borrowed(_)));
        assert_eq!(
            script_style_tokenizer_passes(),
            before,
            "ordinary page ran the raw-text tokenizer pass: {page:?}"
        );
    }

    // The exact tokenizer still runs, and runs exactly once, for a genuinely
    // unterminated block.
    let before = script_style_tokenizer_passes();
    let closed = close_unterminated_script_or_style("<script>var secret = 1;");
    assert_eq!(closed.as_ref(), "<script>var secret = 1;</script>");
    assert_eq!(script_style_tokenizer_passes(), before + 1);
}

#[test]
fn rawtext_eof_fast_path_matches_tokenizer_reference_across_contexts() {
    let borrowed = [
        ("balanced script", "<script>var secret = 1;</script>"),
        (
            "balanced uppercase style",
            "<STYLE media=\"screen\">.a{color:red}</STYLE >",
        ),
        (
            "balanced close tag with quoted attr",
            "<script>x</script foo=\">\">",
        ),
        ("balanced close tag self-closing", "<style>x</style/>"),
        ("script in comment", "<!-- <script> -->"),
        ("unclosed-looking comment", "<!--!><script>x-->"),
        (
            "script in quoted attribute",
            "<p title=\"<script>\">kept</p>",
        ),
        (
            "style in single-quoted attribute",
            "<div data-x='<style>'>kept</div>",
        ),
        ("script in textarea", "<textarea><script>x</textarea>"),
        ("script in noscript", "<noscript><script>x</noscript>"),
        ("script in title", "<title><script>x</title>"),
        ("unterminated textarea at eof", "<textarea><script>x"),
        ("plaintext to eof", "<plaintext><script>x"),
        (
            "balanced script in template",
            "<template><script>x</script></template>",
        ),
        ("foreign script never rawtext", "<svg><script>x"),
        (
            "foreign script in closed template",
            "<template><svg><script>x",
        ),
        (
            "math annotation non-html encoding",
            "<math><annotation-xml encoding=\"text/plain\"><script>x",
        ),
        (
            "legacy script escape closes",
            "<script><!--<script>x</script>--></script>",
        ),
        ("vertical tab tag name", "<script\u{0b}x"),
        (
            "cdata in html content",
            "<!DOCTYPE html><![CDATA[<script>x]]>",
        ),
    ];
    for (label, html) in borrowed {
        assert_eof_close_matches_reference(label, html, html);
        assert!(
            matches!(close_unterminated_script_or_style(html), Cow::Borrowed(_)),
            "{label} must borrow unchanged input"
        );
    }

    for (label, html, suffix) in [
        ("unterminated script", "<script>x", "</script>"),
        ("unterminated style", "<style>x", "</style>"),
        ("partial script close tag", "<script>x</script", "</script>"),
        ("partial style close tag", "<style>x</style", "</style>"),
        (
            "comment abrupt bang close",
            "<!-- --!><script>x",
            "</script>",
        ),
        (
            "comment bang continuation",
            "<!--!>--><script>x",
            "</script>",
        ),
        (
            "nested comment spelling",
            "<!-- <!-- --> <script>x",
            "</script>",
        ),
        (
            "script after quoted greater-than attr",
            "<p title=\"a > b\"><script>x",
            "</script>",
        ),
        (
            "unterminated script in template",
            "<template><script>x",
            "</script>",
        ),
        (
            "unterminated style in template",
            "<template><style>x",
            "</style>",
        ),
        (
            "unterminated script in foreignObject",
            "<svg><foreignObject><script>x",
            "</script>",
        ),
        (
            "unterminated style in foreignObject",
            "<svg><foreignObject><style>x",
            "</style>",
        ),
        (
            "unterminated script in math mtext",
            "<math><mtext><script>x",
            "</script>",
        ),
        (
            "unterminated script in annotation-xml html",
            "<math><annotation-xml encoding=\"text/html\"><script>x",
            "</script>",
        ),
        (
            "unterminated legacy escaped script",
            "<script><!--x",
            "</script>",
        ),
        (
            "unterminated double-escaped script",
            "<script><!--<script>x</script>",
            "</script>",
        ),
    ] {
        let expected = format!("{html}{suffix}");
        assert_eof_close_matches_reference(label, html, &expected);
    }
}

#[test]
fn html_title_handles_deeply_nested_elements_in_linear_time() {
    let deep = format!("{}<title>Deep Title</title>", "<div>".repeat(100_000));
    assert_eq!(title_of(&deep), Some("Deep Title".to_string()));

    // Mismatched end tags beneath deeply nested HTML inside a foreign
    // integration point also stay strictly linear.
    let deep_foreign = format!(
        "<math><mtext>{}{}</mtext></math><title>After Foreign</title>",
        "<div>".repeat(20_000),
        "</span>".repeat(20_000),
    );
    assert_eq!(title_of(&deep_foreign), Some("After Foreign".to_string()));
}
