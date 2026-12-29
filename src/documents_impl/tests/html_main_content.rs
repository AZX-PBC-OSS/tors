//! Main-content extraction: the `legible` adapter, the pre-`legible`
//! `exclude_tags` filter, the zero-DOM preflight ceilings, and the
//! `main_content=False` byte-identity contract.

use super::*;

const ENGLISH_NEWS: &str =
    include_str!("../../../tests/fixtures/html_main_content/english_news.html");
const ENGLISH_BLOG: &str =
    include_str!("../../../tests/fixtures/html_main_content/english_blog.html");
const CHINESE_ARTICLE: &str =
    include_str!("../../../tests/fixtures/html_main_content/chinese_article.html");
const JAPANESE_ARTICLE: &str =
    include_str!("../../../tests/fixtures/html_main_content/japanese_article.html");
const TECHNICAL_GFM: &str =
    include_str!("../../../tests/fixtures/html_main_content/technical_gfm.html");
const SHORT_PAGE: &str = include_str!("../../../tests/fixtures/html_main_content/short_page.html");
const LINK_INDEX: &str = include_str!("../../../tests/fixtures/html_main_content/link_index.html");

fn extract_with(
    tags: &[&str],
    main_content: bool,
    html: &str,
) -> Result<HtmlExtracted, DocumentError> {
    let owned: Vec<String> = tags.iter().map(|tag| (*tag).to_string()).collect();
    html_extract_with_options(
        html.as_bytes().to_vec(),
        None,
        HtmlExtractOptions::new(
            ConvertOptions {
                exclude_tags: Some(&owned),
                ..Default::default()
            },
            main_content,
        ),
    )
}

fn extract_main(html: &str) -> Result<HtmlExtracted, DocumentError> {
    extract_with(&[], true, html)
}

fn expect_no_content(html: &str) -> String {
    let err = extract_main(html).expect_err("main-content extraction must refuse");
    let DocumentError::Convert(message) = err else {
        panic!("NoContent must map to Convert, got {err:?}");
    };
    assert_eq!(
        message,
        "html main-content extraction found no readable content"
    );
    message
}

#[test]
fn unterminated_script_and_style_do_not_leak_through_main_content() {
    for (tag, payload) in [
        ("script", "var S3CR3T = 1;"),
        ("style", ".S3CR3T { color: red; }"),
    ] {
        for excluded in [&[][..], &["nav"][..]] {
            let html = format!(
                "<html><head><title>T</title></head><body><nav>chrome</nav>\
                 <article><p>Hello world. This article has enough readable text to select.</p>\
                 <{tag}>{payload}"
            );
            let extracted = extract_with(excluded, true, &html).unwrap();
            assert!(
                !extracted.markdown.contains("S3CR3T"),
                "{tag} leaked with exclusions {excluded:?}: {:?}",
                extracted.markdown
            );
            assert!(extracted.markdown.contains("Hello world."));
        }
    }
}

#[test]
fn options_builder_and_borrowing_entry_reach_the_same_answer() {
    let options = HtmlExtractOptions::default().with_main_content(true);
    let borrowed =
        html_extract_with_options_cow(Cow::Borrowed(SHORT_PAGE.as_bytes()), Some(5), options)
            .unwrap();
    assert_eq!(borrowed.title.as_deref(), Some("Short"));
    assert!(borrowed.markdown.contains("Hello world."));
}

#[test]
fn main_content_false_is_byte_identical_to_html_extract() {
    for tags in [&[][..], &["nav", "aside", "footer"][..]] {
        let owned: Vec<String> = tags.iter().map(|tag| (*tag).to_string()).collect();
        let plain = html_extract(
            ENGLISH_NEWS.as_bytes().to_vec(),
            Some(12),
            ConvertOptions {
                exclude_tags: Some(&owned),
                ..Default::default()
            },
        )
        .unwrap();
        let opted = html_extract_with_options(
            ENGLISH_NEWS.as_bytes().to_vec(),
            Some(12),
            HtmlExtractOptions::new(
                ConvertOptions {
                    exclude_tags: Some(&owned),
                    ..Default::default()
                },
                false,
            ),
        )
        .unwrap();
        assert_eq!(plain.title, opted.title);
        assert_eq!(plain.markdown, opted.markdown);
    }
    let golden = html_extract(
        SHORT_PAGE.as_bytes().to_vec(),
        None,
        ConvertOptions::default(),
    )
    .unwrap();
    assert_eq!(golden.title.as_deref(), Some("Short notice"));
    assert_eq!(golden.markdown, "Hello world.\n");
}

#[test]
fn english_news_strips_chrome_and_keeps_the_article() {
    let extracted = extract_main(ENGLISH_NEWS).unwrap();
    assert_eq!(
        extracted.title.as_deref(),
        Some("Harbor Bridge Reopens After Winter Repairs")
    );
    let md = extracted.markdown;
    assert!(md.contains("Harbor Bridge reopened to traffic early Monday morning"));
    assert!(md.contains("four hundred steel expansion joints"));
    assert!(md.contains("weekly inspection notes"));
    for chrome in [
        "Home",
        "Subscribe",
        "Trending",
        "Council meets Thursday",
        "Copyright 2026",
        "Privacy",
        "window.analytics",
    ] {
        assert!(
            !md.contains(chrome),
            "chrome leaked into main content: {chrome:?}\n{md}"
        );
    }
}

#[test]
fn english_blog_strips_sidebar_and_footer() {
    let extracted = extract_main(ENGLISH_BLOG).unwrap();
    assert_eq!(
        extracted.title.as_deref(),
        Some("Notes on Slow Kitchen Ferments")
    );
    let md = extracted.markdown;
    assert!(md.contains("small jar of salted cabbage"));
    assert!(md.contains("the daily note helped"));
    for chrome in [
        "Archive",
        "Categories",
        "Kitchen",
        "Written slowly",
        "Contact",
    ] {
        assert!(
            !md.contains(chrome),
            "chrome leaked into main content: {chrome:?}\n{md}"
        );
    }
}

#[test]
fn chinese_and_japanese_articles_keep_their_text_and_punctuation() {
    let zh = extract_main(CHINESE_ARTICLE).unwrap();
    assert_eq!(zh.title.as_deref(), Some("城市图书馆延长夜间开放时间"));
    assert!(zh.markdown.contains("市图书馆本周宣布"));
    assert!(zh.markdown.contains("借几本小说带回家慢慢读"));
    assert!(zh.markdown.contains('，'));
    assert!(!zh.markdown.contains("热门阅读"));

    let ja = extract_main(JAPANESE_ARTICLE).unwrap();
    assert_eq!(ja.title.as_deref(), Some("駅前広場の再整備が完了しました"));
    assert!(ja.markdown.contains("新しい歩行者空間"));
    assert!(ja.markdown.contains("バスの乗り場"));
    assert!(!ja.markdown.contains("関連記事"));
}

#[test]
fn technical_docs_keep_gfm_tables_and_rust_fences() {
    let extracted = extract_main(TECHNICAL_GFM).unwrap();
    assert_eq!(
        extracted.title.as_deref(),
        Some("Bounded Retry Queues in Rust")
    );
    let md = extracted.markdown;
    assert!(md.contains("retry queue needs two limits"));
    let has_table_header = md
        .lines()
        .any(|line| line.starts_with('|') && line.contains("Policy") && line.contains("Fairness"));
    let has_delimiter = md.lines().any(|line| {
        line.starts_with('|')
            && line.contains("--")
            && line.chars().all(|ch| matches!(ch, '|' | '-' | ':' | ' '))
    });
    assert!(has_table_header, "GFM table header missing from:\n{md}");
    assert!(has_delimiter, "GFM table delimiter missing from:\n{md}");
    assert!(md.contains("```rust"), "Rust code fence lost:\n{md}");
    assert!(md.contains("pub fn push"));
    for chrome in ["Docs", "Changelog", "Engineering notes", "License"] {
        assert!(
            !md.contains(chrome),
            "chrome leaked into main content: {chrome:?}\n{md}"
        );
    }
}

#[test]
fn short_nonempty_pages_succeed() {
    let extracted = extract_main(SHORT_PAGE).unwrap();
    assert_eq!(extracted.title.as_deref(), Some("Short notice"));
    assert!(extracted.markdown.contains("Hello world."));
}

#[test]
fn empty_image_only_script_only_and_chrome_only_pages_refuse() {
    for html in [
        "",
        "<html><head><title>Empty</title></head><body></body></html>",
        "<html><body><img src=\"photo.jpg\" alt=\"Article image\"></body></html>",
        "<html><body><script>var secret = 1;</script></body></html>",
        "<html><body><footer><p>Footer boilerplate only</p></footer></body></html>",
    ] {
        expect_no_content(html);
    }
}

#[test]
fn link_index_pages_follow_the_readability_heuristic() {
    let extracted = extract_main(LINK_INDEX).unwrap();
    assert_eq!(extracted.title.as_deref(), Some("Directory of Local Pages"));
    // Readability may return a body candidate for a link index rather than
    // refusing; the link list is the body candidate here.
    assert!(extracted.markdown.contains("[First entry](/one)"));
    assert!(extracted.markdown.contains("[Fifth entry](/five)"));
}

#[test]
fn exclude_tags_filter_runs_before_legible() {
    let excluded_h1 = extract_with(&["h1"], true, ENGLISH_NEWS).unwrap();
    assert!(
        !excluded_h1.markdown.contains("Harbor Bridge Reopens"),
        "h1 was not removed before legible: {}",
        excluded_h1.markdown
    );
    assert!(
        excluded_h1
            .markdown
            .contains("reopened to traffic early Monday")
    );

    let excluded_h2 = extract_with(
        &["h2"],
        true,
        "<html><body><article><h1>Title</h1><h2>Section</h2><p>Body text that is long enough to keep the article candidate.</p><p>Second paragraph with more words for the scorer.</p></article></body></html>",
    )
    .unwrap();
    assert!(!excluded_h2.markdown.contains("Section"));
    assert!(excluded_h2.markdown.contains("Body text"));

    let excluded_aside = extract_with(&["aside"], true, ENGLISH_NEWS).unwrap();
    assert!(!excluded_aside.markdown.contains("Trending"));
    assert!(excluded_aside.markdown.contains("reopened to traffic"));

    let excluded_table = extract_with(&["table"], true, TECHNICAL_GFM).unwrap();
    assert!(!excluded_table.markdown.contains("Peak memory"));
    assert!(excluded_table.markdown.contains("pub fn push"));
    assert!(
        excluded_table.markdown.contains("-> Result<(), Job>"),
        "filter serialization corrupted decoded code text: {}",
        excluded_table.markdown
    );

    let head_page = "<html><head><title>Head Only Title</title><style>.x{color:red}</style></head><body><article><h1>Body Heading</h1><p>The body carries enough readable prose to be selected as the article content.</p><p>A second paragraph keeps the body candidate clear.</p></article></body></html>";
    let excluded_head = extract_with(&["head", "title"], true, head_page).unwrap();
    assert_eq!(excluded_head.title.as_deref(), Some("Head Only Title"));
    assert!(!excluded_head.markdown.contains("Head Only Title"));
    assert!(!excluded_head.markdown.contains(".x{color:red}"));
    assert!(excluded_head.markdown.contains("Body Heading"));
    assert!(excluded_head.markdown.contains("readable prose"));

    let mixed_case = extract_with(&["H1", "ASIDE"], true, ENGLISH_NEWS).unwrap();
    assert!(!mixed_case.markdown.contains("Harbor Bridge Reopens"));
    assert!(!mixed_case.markdown.contains("Trending"));
}

#[test]
fn exclude_tags_truth_decides_the_empty_body_carve_out() {
    let body_excluded = extract_with(&["body"], true, ENGLISH_NEWS).unwrap();
    assert_eq!(
        body_excluded.title.as_deref(),
        Some("Harbor Bridge Reopens After Winter Repairs")
    );
    assert_eq!(body_excluded.markdown, "");

    let original_empty = "<html><head><title>Empty</title></head><body></body></html>";
    let err = extract_with(&["body"], true, original_empty).expect_err("empty body must refuse");
    assert_eq!(
        err.to_string(),
        "html main-content extraction found no readable content"
    );

    let retained_image = extract_with(
        &["p"],
        true,
        "<html><body><p>Only readable text</p><img src=\"photo.jpg\" alt=\"photo\"></body></html>",
    );
    assert!(retained_image.is_err());

    let script_only = extract_with(
        &["script"],
        true,
        "<html><body><script>var secret = 1;</script></body></html>",
    );
    assert!(script_only.is_err());
}

#[test]
fn exclude_filter_matches_only_html_namespace_elements() {
    let prose = "<p>Paragraph one with enough readable words for selection and context.</p>";
    let page = |extra: &str| {
        format!("<html><body><article><h1>Title</h1>{prose}{extra}{prose}</article></body></html>")
    };

    let foreign = page("<svg><aside><p>FOREIGN_ASIDE_MARKER inside svg</p></aside></svg>");
    let md = extract_with(&["aside"], true, &foreign).unwrap().markdown;
    assert!(
        md.contains("FOREIGN_ASIDE_MARKER"),
        "a foreign-namespace aside was matched by tag name: {md}"
    );

    let integration = page(
        "<svg><foreignObject><aside><p>INTEGRATION_DROP_MARKER</p></aside></foreignObject></svg>",
    );
    let md = extract_with(&["aside"], true, &integration)
        .unwrap()
        .markdown;
    assert!(
        !md.contains("INTEGRATION_DROP_MARKER"),
        "an HTML aside inside an integration point was not excluded: {md}"
    );

    let mathml_text =
        page("<math><mtext><aside><p>MATHML_TEXT_DROP_MARKER</p></aside></mtext></math>");
    let md = extract_with(&["aside"], true, &mathml_text)
        .unwrap()
        .markdown;
    assert!(
        !md.contains("MATHML_TEXT_DROP_MARKER"),
        "an HTML aside under a MathML text integration point was not excluded: {md}"
    );
}

#[test]
fn mathml_text_integration_exceptions_stay_foreign() {
    let prose = "<p>Paragraph one with enough readable words for selection and context.</p>";
    for exception in ["mglyph", "malignmark"] {
        let html = format!(
            "<html><body><article><h1>Title</h1>{prose}\
             <math><mtext><{exception}><aside><p>FOREIGN_MARKER</p></aside></{exception}>\
             <aside><p>HTML_MARKER</p></aside></mtext></math>{prose}</article></body></html>"
        );
        let md = extract_with(&["aside"], true, &html).unwrap().markdown;
        assert!(
            md.contains("FOREIGN_MARKER"),
            "{exception} children were incorrectly treated as HTML: {md}"
        );
        assert!(
            !md.contains("HTML_MARKER"),
            "ordinary HTML siblings after {exception} were not excluded: {md}"
        );
    }
}

#[test]
fn exclude_filter_enforces_its_depth_ceiling() {
    let exact = format!(
        "{}text{}",
        "<div>".repeat(MAX_MAIN_CONTENT_DEPTH),
        "</div>".repeat(MAX_MAIN_CONTENT_DEPTH)
    );
    assert!(extract_with(&["span"], true, &exact).is_ok());
    let over = format!(
        "{}text{}",
        "<div>".repeat(MAX_MAIN_CONTENT_DEPTH + 1),
        "</div>".repeat(MAX_MAIN_CONTENT_DEPTH + 1)
    );
    // Without an excluded-tag candidate the pre-check bypasses the filter and
    // the standalone preflight enforces the same depth ceiling.
    let bypass_err = extract_with(&["span"], true, &over)
        .expect_err("depth over the preflight ceiling must refuse");
    assert!(
        bypass_err.to_string().contains("preflight refused"),
        "{bypass_err}"
    );

    // With a candidate present the active filter enforces its own ceiling.
    let with_candidate = format!("<span></span>{over}");
    let err = extract_with(&["span"], true, &with_candidate)
        .expect_err("depth over the filter ceiling must refuse");
    assert!(err.to_string().contains("exclude filter"), "{err}");
}

#[test]
fn exclude_filter_respects_comments_raw_text_and_malformed_markup() {
    let raw_text = "<html><body><p>keep before</p><script>var s = \"<aside>hidden</aside>\";</script><p>keep after</p></body></html>";
    let md = extract_with(&["aside"], true, raw_text).unwrap().markdown;
    assert!(md.contains("keep before"));
    assert!(md.contains("keep after"));
    assert!(!md.contains("hidden"));

    let excluded_script = extract_with(&["script"], true, raw_text).unwrap().markdown;
    assert!(!excluded_script.contains("var s"));
    assert!(excluded_script.contains("keep after"));

    // Void HTML elements and self-closing foreign elements drop only that
    // element so their siblings and subsequent exclusions stay intact.
    let void_and_foreign = "<html><body><article><img src=\"a.png\" alt=\"DROP_IMG\"/>\
                            <svg/><h2>DROP_HEADING</h2>\
                            <p>keep sibling with enough readable prose for selection</p>\
                            <p>another retained paragraph</p></article></body></html>";
    let md = extract_with(&["img", "svg", "h2"], true, void_and_foreign)
        .unwrap()
        .markdown;
    assert!(!md.contains("DROP_IMG"), "excluded void img leaked: {md}");
    assert!(
        !md.contains("DROP_HEADING"),
        "void or foreign self-closing element hid a following exclusion: {md}"
    );
    assert!(
        md.contains("keep sibling"),
        "a void or foreign self-closing exclusion dropped its siblings: {md}"
    );
    assert!(md.contains("another retained paragraph"));

    let comments = "<html><body><!-- <aside>comment</aside> --><p>kept paragraph</p><aside><p>dropped aside</p></aside></body></html>";
    let md = extract_with(&["aside"], true, comments).unwrap().markdown;
    assert!(md.contains("kept paragraph"));
    assert!(!md.contains("dropped aside"));

    let malformed = "<html><body><p>drop one<p>drop two<div>keep sibling</div></body></html>";
    let md = extract_with(&["p"], true, malformed).unwrap().markdown;
    assert!(!md.contains("drop one"));
    assert!(!md.contains("drop two"));
    assert!(md.contains("keep sibling"));
}

#[test]
fn excluded_foreign_breakout_does_not_reinterpret_html_raw_text_as_markup() {
    let page = "<html><body><article>\
        <p>lead paragraph with enough readable prose for article selection.</p>\
        <svg><div>DROP_DIV</div><script>SCRIPT_BEFORE<h1>PHANTOM_HEADING</h1>SCRIPT_AFTER</script>\
        <p>retained trailing paragraph with enough readable prose for article selection.</p>\
        </article></body></html>";

    let md = extract_with(&["div"], true, page).unwrap().markdown;

    assert!(!md.contains("DROP_DIV"), "excluded div leaked: {md}");
    assert!(
        !md.contains("SCRIPT_BEFORE")
            && !md.contains("PHANTOM_HEADING")
            && !md.contains("SCRIPT_AFTER"),
        "HTML script text was reparsed as markup inside the retained SVG: {md}"
    );
    assert!(md.contains("lead paragraph"), "{md}");
    assert!(md.contains("retained trailing paragraph"), "{md}");
}

#[test]
fn exclude_filter_ignores_self_closing_on_html_elements() {
    let script_page = "<html><body><article><h1>Title</h1>\
        <p>Readable paragraph one with enough words for article scoring.</p>\
        <script/>alert('SCRIPT_BODY_LEAK')</script>\
        <style/>.leak { color: red; }</style>\
        <p>Readable paragraph two with enough words for article scoring.</p>\
        </article></body></html>";
    let md = extract_with(&["script", "style"], true, script_page)
        .unwrap()
        .markdown;
    assert!(
        !md.contains("SCRIPT_BODY_LEAK"),
        "excluded <script/> body leaked into the markdown:\n{md}"
    );
    assert!(
        !md.contains(".leak"),
        "excluded <style/> body leaked into the markdown:\n{md}"
    );
    assert!(md.contains("Readable paragraph one"));
    assert!(md.contains("Readable paragraph two"));

    let nav_page = "<html><body><article><h1>Title</h1>\
        <p>Readable paragraph one with enough words for article scoring.</p>\
        <nav/><p>NAV_DROP_MARKER with enough words</p></nav>\
        <p>Readable paragraph two with enough words for article scoring.</p>\
        </article></body></html>";
    let md = extract_with(&["nav"], true, nav_page).unwrap().markdown;
    assert!(
        !md.contains("NAV_DROP_MARKER"),
        "excluded <nav/> subtree leaked into the markdown:\n{md}"
    );
    assert!(md.contains("Readable paragraph one"));
    assert!(md.contains("Readable paragraph two"));
}

#[test]
fn foreign_end_tag_after_nested_foreign_subtree_keeps_filter_and_preflight_in_html() {
    let filter_page = "<html><body><article><h1>Title</h1>\
        <p>Lead paragraph with enough readable prose for article selection.</p>\
        <svg><foreignObject><div><svg><rect></div>\
        <aside><p>DROP_AFTER_NESTED_SVG</p></aside>\
        </foreignObject></svg>\
        <p>Trailing paragraph with enough readable prose for article selection.</p>\
        </article></body></html>";
    let md = extract_with(&["aside"], true, filter_page)
        .unwrap()
        .markdown;
    assert!(
        !md.contains("DROP_AFTER_NESTED_SVG"),
        "excluded <aside> after nested foreign subtree leaked:\n{md}"
    );
    assert!(md.contains("Lead paragraph"));
    assert!(md.contains("Trailing paragraph"));

    // `<title>` is not a foreign breakout start tag: if `</div>` failed to pop
    // the nested `<svg><rect>`, preflight would misclassify `<title>` as SVG
    // and miss the heading/title scalar ceiling.
    let over_title = format!(
        "<svg><foreignObject><div><svg><rect></div><title>{}</title></foreignObject></svg>",
        "a".repeat(MAX_MAIN_CONTENT_HEADING_CHARS + 1)
    );
    assert!(
        preflight_html(&over_title).is_err(),
        "an oversized HTML <title> after a nested foreign subtree must trip preflight"
    );
}

#[test]
fn exclude_filter_end_tags_do_not_reopen_dropped_subtrees() {
    for (open, close) in [("<span>", "</span>"), ("<b>", "</b>")] {
        let page = format!(
            "<html><body><article><p>lead paragraph with enough readable prose</p>\
             {open}<h2>DROP_BEFORE_END{close}<p>DROP_AFTER_END</p></h2>\
             <p>retained trailing paragraph</p></article></body></html>"
        );
        let md = extract_with(&["h2"], true, &page).unwrap().markdown;
        assert!(
            !md.contains("DROP_BEFORE_END") && !md.contains("DROP_AFTER_END"),
            "{close} reopened an excluded subtree: {md}"
        );
        assert!(md.contains("lead paragraph"));
        assert!(md.contains("retained trailing paragraph"));
    }
}

#[test]
fn exclude_filter_mismatched_heading_end_tags_close_the_open_heading() {
    let page = "<html><body><article><h2>DROP_HEADING</h1>\
                <p>Retained paragraph with enough readable prose for article selection.</p>\
                <p>A second retained paragraph keeps the body candidate clear.</p></article></body></html>";

    let md = extract_with(&["h2"], true, page).unwrap().markdown;

    assert!(!md.contains("DROP_HEADING"));
    assert!(md.contains("Retained paragraph"), "{md}");
}

#[test]
fn exclude_filter_ruby_starts_apply_their_implied_end_rules() {
    let rb = "<html><body><article><p>DROP_BEFORE<rb>RETAINED_RUBY\
              <div>Retained paragraph with enough readable prose for article selection.</div>\
              <div>A second retained paragraph keeps the body candidate clear.</div></article></body></html>";
    let md = extract_with(&["p"], true, rb).unwrap().markdown;
    assert!(!md.contains("DROP_BEFORE"));
    assert!(md.contains("RETAINED_RUBY"), "{md}");
    assert!(md.contains("Retained paragraph"), "{md}");

    let rt = "<html><body><article><p>DROP_BEFORE<rtc><rt>DROP_AFTER</rt></rtc>\
              <div>Retained paragraph with enough readable prose for article selection.</div>\
              <div>A second retained paragraph keeps the body candidate clear.</div></article></body></html>";
    let md = extract_with(&["rtc"], true, rt).unwrap().markdown;
    assert!(md.contains("DROP_BEFORE"));
    assert!(
        !md.contains("DROP_AFTER"),
        "an rt start must not implicitly close its rtc parent: {md}"
    );
    assert!(md.contains("Retained paragraph"), "{md}");
}

#[test]
fn exclude_filter_form_starts_close_a_dropped_paragraph() {
    let page = "<html><body><article><p>DROP_BEFORE<form></form>\
                <div>Retained paragraph with enough readable prose for article selection.</div>\
                <div>A second retained paragraph keeps the body candidate clear.</div></article></body></html>";

    let md = extract_with(&["p"], true, page).unwrap().markdown;

    assert!(!md.contains("DROP_BEFORE"), "{md}");
    assert!(md.contains("Retained paragraph"), "{md}");
}

#[test]
fn exclude_filter_paragraph_end_tags_respect_button_scope() {
    let page = "<html><body><article><p>DROP_BEFORE<button></p>DROP_AFTER</button></p>\
                <div>Retained paragraph with enough readable prose for article selection.</div>\
                <div>A second retained paragraph keeps the body candidate clear.</div></article></body></html>";

    let md = extract_with(&["p"], true, page).unwrap().markdown;

    assert!(
        !md.contains("DROP_BEFORE") && !md.contains("DROP_AFTER"),
        "a paragraph end tag crossed button scope and reopened the excluded subtree: {md}"
    );
    assert!(md.contains("Retained paragraph"));
}

#[test]
fn exclude_filter_block_starts_respect_button_scope_barriers() {
    let page = "<html><body><article><p>DROP_BEFORE<object><div>DROP_AFTER</div></object></p>\
                <div>Retained paragraph with enough readable prose for article selection.</div>\
                <div>A second retained paragraph keeps the body candidate clear.</div></article></body></html>";

    let md = extract_with(&["p"], true, page).unwrap().markdown;

    assert!(
        !md.contains("DROP_BEFORE") && !md.contains("DROP_AFTER"),
        "a block start crossed an object barrier and reopened the excluded paragraph: {md}"
    );
    assert!(md.contains("Retained paragraph"));
}

#[test]
fn exclude_filter_container_end_tags_respect_table_scope() {
    let page = "<html><body><article><div>DROP_BEFORE<table></div>DROP_AFTER</table></div>\
                <p>Retained paragraph with enough readable prose for article selection.</p>\
                <p>A second retained paragraph keeps the body candidate clear.</p></article></body></html>";

    let md = extract_with(&["div"], true, page).unwrap().markdown;

    assert!(
        !md.contains("DROP_BEFORE") && !md.contains("DROP_AFTER"),
        "a container end tag crossed table scope and reopened the excluded subtree: {md}"
    );
    assert!(md.contains("Retained paragraph"));
}

#[test]
fn exclude_filter_option_end_tags_respect_the_current_node() {
    for tag in ["option", "optgroup"] {
        let page = format!(
            "<html><body><article><{tag}>DROP_BEFORE<span></{tag}>DROP_AFTER</span></{tag}>\
             <div>Retained paragraph with enough readable prose for article selection.</div>\
             <div>A second retained paragraph keeps the body candidate clear.</div></article></body></html>"
        );

        let md = extract_with(&[tag], true, &page).unwrap().markdown;

        assert!(
            !md.contains("DROP_BEFORE") && !md.contains("DROP_AFTER"),
            "an option end tag crossed its current node and reopened the excluded {tag}: {md}"
        );
        assert!(md.contains("Retained paragraph"));
    }
}

#[test]
fn exclude_filter_select_end_tags_respect_table_scope() {
    let page = "<html><body><article><select>DROP_BEFORE<table></select>DROP_AFTER</table></select>\
                <p>Retained paragraph with enough readable prose for article selection.</p>\
                <p>A second retained paragraph keeps the body candidate clear.</p></article></body></html>";

    let md = extract_with(&["select"], true, page).unwrap().markdown;

    assert!(
        !md.contains("DROP_BEFORE") && !md.contains("DROP_AFTER"),
        "a select end tag crossed table scope and reopened the excluded subtree: {md}"
    );
    assert!(md.contains("Retained paragraph"));
}

#[test]
fn preflight_container_end_tags_preserve_scope_barriers() {
    let prefix = format!(
        "<blockquote><table></blockquote>{}",
        "<blockquote>".repeat(MAX_MAIN_CONTENT_PREFIX_DEPTH)
    );

    assert!(
        preflight_html(&prefix).is_err(),
        "a container end tag crossed table scope and hid an active Markdown prefix"
    );
}

#[test]
fn exclude_filter_preserves_markup_text_in_rcdata_and_plaintext() {
    let rcdata = "<html><body><textarea><aside>DROP_RCDATA</aside></textarea></body></html>";
    let err = extract_with(&["aside"], true, rcdata).expect_err(
        "retained RCDATA must reach legible rather than trigger the empty-body carve-out",
    );
    assert_eq!(
        err.to_string(),
        "html main-content extraction found no readable content"
    );

    let plaintext = "<html><body><article><p>lead paragraph with enough readable prose</p>\
                     <plaintext>KEEP_PLAINTEXT <aside>DROP_PLAINTEXT</aside>";
    let md = extract_with(&["aside"], true, plaintext).unwrap().markdown;
    assert!(md.contains("KEEP_PLAINTEXT"), "plaintext was lost: {md}");
    assert!(
        md.contains("DROP_PLAINTEXT"),
        "plaintext markup text was treated as an element: {md}"
    );
}

#[test]
fn preflight_counts_noscript_elements_before_legible_removes_them() {
    let nested = format!(
        "<body><noscript>{}text{}</noscript>",
        "<div>".repeat(MAX_MAIN_CONTENT_DEPTH + 1),
        "</div>".repeat(MAX_MAIN_CONTENT_DEPTH + 1)
    );
    assert!(
        preflight_html(&nested).is_err(),
        "noscript hid genuinely nested elements from the depth ceiling"
    );
}

#[test]
fn preflight_generic_end_tags_respect_special_element_barriers() {
    let heading = format!(
        "<span><h1><aside></span>{}",
        "a".repeat(MAX_MAIN_CONTENT_HEADING_CHARS + 1)
    );
    assert!(
        preflight_html(&heading).is_err(),
        "an ignored span end tag hid the rest of an open heading"
    );

    let prefix = format!(
        "<span><blockquote><aside></span>{}",
        "<blockquote>".repeat(MAX_MAIN_CONTENT_PREFIX_DEPTH)
    );
    assert!(
        preflight_html(&prefix).is_err(),
        "an ignored span end tag hid an active Markdown prefix"
    );
}

#[test]
fn preflight_formatting_end_tags_preserve_furthest_blocks() {
    let heading = format!(
        "<b><h1></b>{}",
        "a".repeat(MAX_MAIN_CONTENT_HEADING_CHARS + 1)
    );
    assert!(
        preflight_html(&heading).is_err(),
        "an adoption-agency end tag hid the rest of an open heading"
    );

    let prefix = format!(
        "<b><blockquote></b>{}",
        "<blockquote>".repeat(MAX_MAIN_CONTENT_PREFIX_DEPTH)
    );
    assert!(
        preflight_html(&prefix).is_err(),
        "an adoption-agency end tag hid an active Markdown prefix"
    );
}

#[test]
fn heading_starts_do_not_close_through_special_elements() {
    let heading = format!(
        "<h1><blockquote><h2></h2>{}",
        "a".repeat(MAX_MAIN_CONTENT_HEADING_CHARS + 1)
    );
    assert!(
        preflight_html(&heading).is_err(),
        "a nested heading start hid the still-open outer heading"
    );

    let prefix = format!(
        "<h1><blockquote><h2></h2>{}",
        "<blockquote>".repeat(MAX_MAIN_CONTENT_PREFIX_DEPTH)
    );
    assert!(
        preflight_html(&prefix).is_err(),
        "a nested heading start hid an active Markdown prefix"
    );

    let page = "<html><body><article><p>lead paragraph with enough readable prose</p>\
                <h1>DROP_OUTER<aside><h2>DROP_INNER</h2></aside>DROP_AFTER</h1>\
                <p>retained trailing paragraph</p></article></body></html>";
    let md = extract_with(&["h1"], true, page).unwrap().markdown;
    assert!(
        !md.contains("DROP_OUTER") && !md.contains("DROP_INNER") && !md.contains("DROP_AFTER"),
        "a nested heading start reopened the excluded outer heading: {md}"
    );
    assert!(md.contains("lead paragraph"));
    assert!(md.contains("retained trailing paragraph"));
}

#[test]
fn list_item_starts_respect_special_element_barriers() {
    let prefix = format!(
        "<ul><li><blockquote><li></li>{}",
        "<blockquote>".repeat(MAX_MAIN_CONTENT_PREFIX_DEPTH)
    );
    assert!(
        preflight_html(&prefix).is_err(),
        "a nested list item hid an active Markdown prefix"
    );

    let page = "<html><body><article><p>lead paragraph with enough readable prose</p>\
                <ul><li>DROP_OUTER<blockquote><li>DROP_INNER</li>DROP_AFTER</blockquote></li></ul>\
                <p>retained trailing paragraph</p></article></body></html>";
    let md = extract_with(&["li"], true, page).unwrap().markdown;
    assert!(
        !md.contains("DROP_OUTER") && !md.contains("DROP_INNER") && !md.contains("DROP_AFTER"),
        "a nested list item reopened the excluded outer item: {md}"
    );
    assert!(md.contains("lead paragraph"));
    assert!(md.contains("retained trailing paragraph"));
}

#[test]
fn option_starts_close_only_the_current_option_or_group() {
    let option_prefix = format!(
        "<select><option><blockquote><option></option>{}",
        "<blockquote>".repeat(MAX_MAIN_CONTENT_PREFIX_DEPTH)
    );
    assert!(
        preflight_html(&option_prefix).is_err(),
        "a nested option hid an active Markdown prefix"
    );
    let group_prefix = format!(
        "<select><optgroup><option><blockquote><optgroup></optgroup>{}",
        "<blockquote>".repeat(MAX_MAIN_CONTENT_PREFIX_DEPTH)
    );
    assert!(
        preflight_html(&group_prefix).is_err(),
        "a nested optgroup hid an active Markdown prefix"
    );
}

#[test]
fn optgroup_end_tags_use_the_last_active_nodes() {
    let mut html =
        String::from("<a><div></a></div><select><optgroup><option><a><div></a></div></optgroup>");
    html.push_str(&"<div>".repeat(MAX_MAIN_CONTENT_DEPTH - 1));
    assert!(
        preflight_html(&html).is_ok(),
        "closing the option and optgroup must make room for the exact depth ceiling"
    );

    html.push_str("<div>");
    assert!(
        preflight_html(&html).is_err(),
        "an optgroup end tag must not inspect a tombstone at the physical tail"
    );
}

#[test]
fn ruby_and_anchor_starts_preserve_special_furthest_blocks() {
    for html in [
        format!(
            "<ruby><rt><blockquote><rt></rt>{}",
            "<blockquote>".repeat(MAX_MAIN_CONTENT_PREFIX_DEPTH)
        ),
        format!(
            "<a><blockquote><a></a>{}",
            "<blockquote>".repeat(MAX_MAIN_CONTENT_PREFIX_DEPTH)
        ),
    ] {
        assert!(
            preflight_html(&html).is_err(),
            "an implicit close hid an active Markdown prefix: {}",
            &html[..html.len().min(120)]
        );
    }
}

#[test]
fn preflight_pins_the_element_ceiling() {
    let exact = "<div></div>".repeat(MAX_MAIN_CONTENT_ELEMENTS);
    assert!(preflight_html(&exact).is_ok());
    let mut over = exact;
    over.push_str("<div></div>");
    assert!(preflight_html(&over).is_err());
}

#[test]
fn preflight_pins_the_depth_ceiling_and_flat_omitted_end_tags() {
    let exact = format!(
        "{}text{}",
        "<div>".repeat(MAX_MAIN_CONTENT_DEPTH),
        "</div>".repeat(MAX_MAIN_CONTENT_DEPTH)
    );
    assert!(preflight_html(&exact).is_ok());
    let over = format!(
        "{}text{}",
        "<div>".repeat(MAX_MAIN_CONTENT_DEPTH + 1),
        "</div>".repeat(MAX_MAIN_CONTENT_DEPTH + 1)
    );
    assert!(preflight_html(&over).is_err());

    for html in [
        "<p>one".repeat(400),
        format!("<ul>{}</ul>", "<li>item".repeat(400)),
        format!("<table>{}</table>", "<tr><td>cell".repeat(400)),
        format!("<table><tr>{}</tr></table>", "<td>cell".repeat(400)),
        "<table>".repeat(300),
        "<table><tr><td>x</td></tr>".repeat(300),
        "<table><tr><td>x</td>".repeat(300),
        "<table><tr><td>x</table>".repeat(300),
        format!("<select>{}</select>", "<option>value".repeat(400)),
    ] {
        assert!(
            preflight_html(&html).is_ok(),
            "flat omitted-end HTML was refused"
        );
    }

    // Tables inside a cell genuinely nest under HTML5's "in cell" mode and
    // still enforce the depth ceiling.
    let nested_in_cells = "<table><tr><td>".repeat(MAX_MAIN_CONTENT_DEPTH / 3 + 1);
    assert!(
        preflight_html(&nested_in_cells).is_err(),
        "nested tables inside cells must still trip the depth ceiling"
    );

    // Public main-content extraction admits flat repeated `<table>` starts.
    let flat_tables_page = format!(
        "<html><body><article><p>{}</p>{}<p>tail paragraph with plenty of prose.</p></article></body></html>",
        "readable prose for article selection ".repeat(10),
        "<table>".repeat(255)
    );
    assert!(
        extract_main(&flat_tables_page).is_ok(),
        "255 flat <table> start tags must not trip the main-content depth ceiling"
    );
}

#[test]
fn preflight_pins_heading_meta_title_and_prefix_ceilings() {
    let exact_headings = "<h1>h</h1>".repeat(MAX_MAIN_CONTENT_HEADINGS);
    assert!(preflight_html(&exact_headings).is_ok());
    let over_headings = "<h1>h</h1>".repeat(MAX_MAIN_CONTENT_HEADINGS + 1);
    assert!(preflight_html(&over_headings).is_err());

    let exact_metas = "<meta>".repeat(MAX_MAIN_CONTENT_METAS);
    assert!(preflight_html(&exact_metas).is_ok());
    let over_metas = "<meta>".repeat(MAX_MAIN_CONTENT_METAS + 1);
    assert!(preflight_html(&over_metas).is_err());

    let chars = "a".repeat(MAX_MAIN_CONTENT_HEADING_CHARS);
    let exact_title = format!("<title>{chars}</title>");
    assert!(preflight_html(&exact_title).is_ok());
    let over_title = format!("<title>{chars}b</title>");
    assert!(preflight_html(&over_title).is_err());
    let exact_heading = format!("<h1>{chars}</h1>");
    assert!(preflight_html(&exact_heading).is_ok());
    let over_heading = format!("<h2>{chars}b</h2>");
    assert!(preflight_html(&over_heading).is_err());
    let self_closing_heading = format!("<h1/>{chars}b");
    assert!(
        preflight_html(&self_closing_heading).is_err(),
        "a self-closing heading start bypassed the scalar ceiling"
    );
    let multibyte = "é".repeat(MAX_MAIN_CONTENT_HEADING_CHARS);
    assert!(preflight_html(&format!("<h1>{multibyte}</h1>")).is_ok());
    assert!(preflight_html(&format!("<h1>{multibyte}é</h1>")).is_err());

    let exact_prefix = format!(
        "{}text{}",
        "<blockquote>".repeat(MAX_MAIN_CONTENT_PREFIX_DEPTH),
        "</blockquote>".repeat(MAX_MAIN_CONTENT_PREFIX_DEPTH)
    );
    assert!(preflight_html(&exact_prefix).is_ok());
    let over_prefix = format!(
        "{}text{}",
        "<blockquote>".repeat(MAX_MAIN_CONTENT_PREFIX_DEPTH + 1),
        "</blockquote>".repeat(MAX_MAIN_CONTENT_PREFIX_DEPTH + 1)
    );
    assert!(preflight_html(&over_prefix).is_err());
}

#[test]
fn preflight_form_end_tags_inside_templates_close_descendant_headings() {
    let trailing = "a".repeat(MAX_MAIN_CONTENT_HEADING_CHARS + 1);
    let html = format!("<template><form><h1>short</form>{trailing}</template>");

    assert!(
        preflight_html(&html).is_ok(),
        "a template form end tag must pop its descendant heading"
    );
}

#[test]
fn preflight_counts_nested_text_after_a_self_closing_heading_start() {
    let chars = "a".repeat(MAX_MAIN_CONTENT_HEADING_CHARS);
    let exact = format!("<h1/><span>{chars}</span></h1>");
    assert!(preflight_html(&exact).is_ok());

    let over = format!("<h1/><span>{chars}b</span></h1>");
    assert!(
        preflight_html(&over).is_err(),
        "nested markup hid text belonging to the open heading"
    );
}

#[test]
fn preflight_self_closing_non_void_html_containers_still_nest() {
    let exact = format!(
        "{}text{}",
        "<div/>".repeat(MAX_MAIN_CONTENT_DEPTH),
        "</div>".repeat(MAX_MAIN_CONTENT_DEPTH)
    );
    assert!(preflight_html(&exact).is_ok());

    let over = format!(
        "{}text{}",
        "<div/>".repeat(MAX_MAIN_CONTENT_DEPTH + 1),
        "</div>".repeat(MAX_MAIN_CONTENT_DEPTH + 1)
    );
    assert!(
        preflight_html(&over).is_err(),
        "HTML5 ignores the self-closing slash on non-void HTML containers"
    );

    let over_prefix = "<blockquote/>".repeat(MAX_MAIN_CONTENT_PREFIX_DEPTH + 1);
    assert!(
        preflight_html(&over_prefix).is_err(),
        "self-closing blockquotes still contribute to Markdown prefix depth"
    );
}

#[test]
fn preflight_counts_end_br_tags_as_breaks_for_prefix_amplification() {
    let open = "<blockquote>".repeat(MAX_MAIN_CONTENT_PREFIX_DEPTH);
    let close = "</blockquote>".repeat(MAX_MAIN_CONTENT_PREFIX_DEPTH);
    let bytes_per_break = (MAX_MAIN_CONTENT_PREFIX_DEPTH * 2) as u64;
    let newlines =
        "\n".repeat((MAX_MAIN_CONTENT_PREFIX_AMPLIFICATION_BYTES / bytes_per_break - 1) as usize);
    let exact = format!("{open}{newlines}</br>{close}");
    assert!(preflight_html(&exact).is_ok());

    let over = format!("{open}{newlines}</br></br>{close}");
    assert!(
        preflight_html(&over).is_err(),
        "HTML5 tree construction turns an end br tag into a break element"
    );
}

#[test]
fn preflight_counts_end_paragraph_tags_that_create_elements() {
    let open = "<blockquote>".repeat(MAX_MAIN_CONTENT_PREFIX_DEPTH);
    let close = "</blockquote>".repeat(MAX_MAIN_CONTENT_PREFIX_DEPTH);
    let bytes_per_paragraph = (MAX_MAIN_CONTENT_PREFIX_DEPTH * 2) as u64;
    let newlines = "\n"
        .repeat((MAX_MAIN_CONTENT_PREFIX_AMPLIFICATION_BYTES / bytes_per_paragraph - 1) as usize);
    let exact = format!("{open}{newlines}</p>{close}");
    assert!(preflight_html(&exact).is_ok());

    let over = format!("{open}{newlines}</p></p>{close}");
    assert!(
        preflight_html(&over).is_err(),
        "an end p tag with no open paragraph creates and closes a paragraph"
    );
}

#[test]
fn preflight_pins_the_prefix_amplification_ceiling() {
    let open = "<blockquote>".repeat(MAX_MAIN_CONTENT_PREFIX_DEPTH);
    let close = "</blockquote>".repeat(MAX_MAIN_CONTENT_PREFIX_DEPTH);
    let bytes_per_newline = (MAX_MAIN_CONTENT_PREFIX_DEPTH * 2) as u64;
    let exact_newlines = MAX_MAIN_CONTENT_PREFIX_AMPLIFICATION_BYTES / bytes_per_newline;
    let exact = format!("{open}{}{close}", "\n".repeat(exact_newlines as usize));
    assert!(
        preflight_html(&exact).is_ok(),
        "exact amplification ceiling was refused"
    );
    let over = format!("{open}{}{close}", "\n".repeat(exact_newlines as usize + 1));
    assert!(
        preflight_html(&over).is_err(),
        "one newline past the amplification ceiling was admitted"
    );
}

#[test]
fn preflight_survives_adoption_agency_and_foster_parenting_stress() {
    let adoption = "<b><i><u><s><p>text</b></i></u></s></p>".repeat(500);
    assert!(preflight_html(&adoption).is_ok());
    let foster = "<table><div>fostered</div><tr><td>cell</td></tr></table>".repeat(500);
    assert!(preflight_html(&foster).is_ok());
    let malformed = "<table><tbody><tr><td>a<table><tr><td>b</table>c</table>";
    assert!(preflight_html(malformed).is_ok());
}

#[test]
fn exclude_filter_preserves_escaped_text_without_reinterpreting_markup() {
    let html = r#"<html><body>
<nav><a href="/">Home</a></nav>
<article>
<h1>HTML Guide</h1>
<p>Wrap text with <code>&lt;div&gt;</code> and close it with <code>&lt;/div&gt;</code>.</p>
<p>Scripts look like &lt;script&gt;alert(1)&lt;/script&gt; and headings like &lt;h2&gt;Sub&lt;/h2&gt;.</p>
<p>Double-escaped text stays literal: &amp;lt;section&amp;gt;.</p>
<p title="a&quot;&gt;&lt;h2&gt;ATTR_INJECTED&lt;/h2&gt;&lt;p x=&quot;b">See <a href="https://example.com/item?x=1&amp;copy;" title="a&quot;b&lt;c">reference link</a> for details.</p>
</article>
</body></html>"#;
    let md = extract_with(&["nav"], true, html).unwrap().markdown;
    assert!(md.contains("<div>"), "escaped <div> was lost:\n{md}");
    assert!(md.contains("</div>"), "escaped </div> was lost:\n{md}");
    assert!(
        md.contains("<script>alert(1)</script>"),
        "escaped <script> was reinterpreted as raw text:\n{md}"
    );
    assert!(
        md.contains("<h2>Sub</h2>"),
        "escaped <h2> was reinterpreted as a heading:\n{md}"
    );
    assert!(
        md.contains("&lt;section&gt;"),
        "double-escaped entity was decoded twice:\n{md}"
    );
    assert!(
        !md.contains("ATTR_INJECTED"),
        "escaped quote/angle brackets in a retained attribute broke out into markup:\n{md}"
    );
    assert!(
        md.contains("https://example.com/item?x=1&amp;copy;"),
        "entity-bearing href was not preserved with a single decode:\n{md}"
    );
    assert!(
        !md.contains('©'),
        "entity-bearing href was decoded twice:\n{md}"
    );
    assert!(
        md.contains("\"a\\\"b<c\""),
        "retained title attribute lost its escaped characters:\n{md}"
    );

    let many_escaped_divs = format!(
        "<html><body><nav>chrome</nav><article>\
         <p>Readable prose before literal tags so article selection stays steady.</p>\
         <p>{}</p>\
         <p>Second readable paragraph with enough words for article scoring.</p>\
         </article></body></html>",
        "&lt;div&gt;".repeat(300)
    );
    let extracted = extract_with(&["nav"], true, &many_escaped_divs).unwrap();
    assert!(
        extracted.markdown.contains("<div><div>"),
        "escaped divs must not trip the preflight depth ceiling or disappear:\n{}",
        extracted.markdown
    );
}

#[test]
fn sibling_and_breakout_foreign_elements_do_not_trip_depth_or_exclude_leak() {
    for (label, repeated) in [
        ("sibling svg", "<svg></svg>".repeat(300)),
        ("self-closing svg", "<svg/>".repeat(300)),
        ("sibling math", "<math></math>".repeat(300)),
        ("svg breakout", "<svg><p></p>".repeat(300)),
    ] {
        let html = format!(
            "<html><body><article><p>Body paragraph with readable prose.</p>{repeated}</article></body></html>"
        );
        let extracted = extract_main(&html);
        assert!(
            extracted.is_ok(),
            "{label} must not leak depth frames: {extracted:?}"
        );
    }

    let svg_excluded = "<html><body><article>\
                        <svg><g><rect/></g><text>DROP_SVG</text></svg>\
                        <p>Retained paragraph with enough readable prose for article selection.</p>\
                        <p>Second retained paragraph keeps the article candidate clear.</p>\
                        </article></body></html>";
    let md = extract_with(&["svg"], true, svg_excluded).unwrap().markdown;
    assert!(!md.contains("DROP_SVG"), "excluded svg leaked: {md}");
    assert!(
        md.contains("Retained paragraph"),
        "excluded svg dropped trailing body content: {md}"
    );

    let svg_breakout = "<html><body><article>\
                        <svg><p>Breakout paragraph with readable prose after svg.</p>\
                        <p>Second breakout paragraph keeps the candidate strong.</p>\
                        </article></body></html>";
    let breakout_md = extract_with(&["svg"], true, svg_breakout).unwrap().markdown;
    assert!(
        breakout_md.contains("Breakout paragraph"),
        "foreign breakout out of excluded svg must resume retained content: {breakout_md}"
    );

    let foreign_self_closing = "<html><body><article>\
                                <svg><foreignObject><div/>DROP_INSIDE_DIV</div>\
                                <img src=\"x.png\" alt=\"DROP_IMG\"/>KEEP_AFTER_VOID\
                                </foreignObject></svg>\
                                <p>Trailing paragraph with enough readable prose after foreignObject.</p>\
                                <p>Second trailing paragraph keeps the candidate strong.</p>\
                                </article></body></html>";
    let foreign_md = extract_with(&["div", "img"], true, foreign_self_closing)
        .unwrap()
        .markdown;
    assert!(
        !foreign_md.contains("DROP_INSIDE_DIV"),
        "non-void <div/> inside foreignObject must drop its subtree: {foreign_md}"
    );
    assert!(
        !foreign_md.contains("DROP_IMG"),
        "excluded void <img/> inside foreignObject must drop: {foreign_md}"
    );
    assert!(
        foreign_md.contains("KEEP_AFTER_VOID"),
        "void <img/> inside foreignObject must not drop its sibling text: {foreign_md}"
    );
    assert!(
        foreign_md.contains("Trailing paragraph"),
        "closed non-void and void exclusions inside foreignObject must preserve foreign closing: {foreign_md}"
    );
}

#[test]
fn excluding_media_only_bodies_triggers_the_empty_body_carve_out() {
    for (label, tags, html) in [
        (
            "figure wrapping img",
            &["figure"][..],
            "<html><head><title>Photo</title></head><body><figure><img src=\"a.png\" alt=\"a\"></figure></body></html>",
        ),
        (
            "standalone img",
            &["img"][..],
            "<html><head><title>Photo</title></head><body><img src=\"a.png\" alt=\"a\"></body></html>",
        ),
        (
            "standalone svg",
            &["svg"][..],
            "<html><head><title>Icon</title></head><body><svg><rect/></svg></body></html>",
        ),
    ] {
        let extracted = extract_with(tags, true, html).unwrap();
        assert_eq!(
            extracted.markdown, "",
            "{label} should trigger empty-body carve-out"
        );
        assert!(extracted.title.is_some(), "{label} should preserve title");
    }

    // Originally image-only (not removed) and script-only (even when excluded)
    // still refuse with NoContent.
    assert!(
        extract_with(
            &["nav"],
            true,
            "<html><body><img src=\"a.png\" alt=\"a\"></body></html>",
        )
        .is_err()
    );
    assert!(
        extract_with(
            &["script"],
            true,
            "<html><body><script>var x = 1;</script></body></html>",
        )
        .is_err()
    );
}

#[test]
fn exclude_filter_keeps_tombstoned_form_descendants_dropped() {
    let page = "<html><body><article><h1>Title</h1>\
        <p>lead paragraph with enough readable prose for article selection</p>\
        <form><div>DROP_BEFORE</form>LEAKED_AFTER</div>\
        <p>retained trailing paragraph with enough readable prose for article selection</p>\
        </article></body></html>";
    let md = extract_with(&["form"], true, page).unwrap().markdown;
    assert!(!md.contains("DROP_BEFORE"), "form text leaked:\n{md}");
    assert!(
        !md.contains("LEAKED_AFTER"),
        "descendant text after tombstoned </form> leaked:\n{md}"
    );
    assert!(md.contains("lead paragraph"), "{md}");
    assert!(md.contains("retained trailing paragraph"), "{md}");

    let nested = "<html><body><article>\
        <p>lead paragraph with enough readable prose for article selection.</p>\
        <blockquote><p>KEPT_BEFORE</p><form><blockquote>DROP_IN_FORM</form>LEAK_IN_FORM</blockquote><p>AFTER_FORM</p></blockquote>\
        <p>retained trailing paragraph with enough readable prose for article selection.</p>\
        </article></body></html>";
    let nested_md = extract_with(&["form"], true, nested).unwrap().markdown;
    assert!(
        !nested_md.contains("DROP_IN_FORM") && !nested_md.contains("LEAK_IN_FORM"),
        "excluded form descendant text leaked:\n{nested_md}"
    );
    assert!(
        nested_md.contains("> AFTER_FORM"),
        "suppressed form descendant end tag closed the kept outer blockquote:\n{nested_md}"
    );
}

#[test]
fn exclude_filter_keeps_adoption_agency_descendants_dropped_and_preserves_kept_containers() {
    let inline_page = "<html><body><article>\
        <p>lead paragraph with enough readable prose for article selection.</p>\
        <blockquote>KEPT_INSIDE<b><blockquote>DROP_IN_B</b>LEAK_INNER</blockquote>AFTER_INNER</blockquote>\
        <p>retained trailing paragraph with enough readable prose for article selection.</p>\
        </article></body></html>";
    let inline_md = extract_with(&["b"], true, inline_page).unwrap().markdown;
    assert!(
        !inline_md.contains("DROP_IN_B") && !inline_md.contains("LEAK_INNER"),
        "text inside adoption-agency excluded descendant leaked:\n{inline_md}"
    );
    assert!(
        inline_md
            .lines()
            .any(|line| line.starts_with("> ") && line.contains("AFTER_INNER")),
        "suppressed descendant end tag closed the kept outer blockquote:\n{inline_md}"
    );

    let block_page = "<html><body><article>\
        <p>lead paragraph with enough readable prose for article selection.</p>\
        <blockquote><p>KEPT_INSIDE</p><b><blockquote>DROP_IN_B</b>LEAK_INNER</blockquote><p>AFTER_INNER</p></blockquote>\
        <p>retained trailing paragraph with enough readable prose for article selection.</p>\
        </article></body></html>";
    let block_md = extract_with(&["b"], true, block_page).unwrap().markdown;
    assert!(
        !block_md.contains("DROP_IN_B") && !block_md.contains("LEAK_INNER"),
        "text inside adoption-agency excluded descendant leaked:\n{block_md}"
    );
    assert!(
        block_md.contains("> AFTER_INNER"),
        "suppressed descendant end tag closed the kept outer blockquote:\n{block_md}"
    );

    let anchor_page = "<html><body><article>\
        <p>lead paragraph with enough readable prose for article selection.</p>\
        <a href=\"https://example.com/a\"><div>DROP_BEFORE<a href=\"https://example.com/b\">DROP_INNER</a>LEAK_AFTER_ANCHOR</div>\
        <p>retained trailing paragraph with enough readable prose for article selection.</p>\
        </article></body></html>";
    let anchor_md = extract_with(&["a"], true, anchor_page).unwrap().markdown;
    assert!(
        !anchor_md.contains("DROP_BEFORE")
            && !anchor_md.contains("DROP_INNER")
            && !anchor_md.contains("LEAK_AFTER_ANCHOR"),
        "descendant text after nested-anchor tombstone leaked:\n{anchor_md}"
    );

    let nobr_page = "<html><body><article>\
        <p>lead paragraph with enough readable prose for article selection.</p>\
        <nobr><div>DROP_BEFORE<nobr>DROP_INNER</nobr>LEAK_AFTER_NOBR</div>\
        <p>retained trailing paragraph with enough readable prose for article selection.</p>\
        </article></body></html>";
    let nobr_md = extract_with(&["nobr"], true, nobr_page).unwrap().markdown;
    assert!(
        !nobr_md.contains("DROP_BEFORE")
            && !nobr_md.contains("DROP_INNER")
            && !nobr_md.contains("LEAK_AFTER_NOBR"),
        "descendant text after nested-nobr tombstone leaked:\n{nobr_md}"
    );
    assert!(nobr_md.contains("retained trailing paragraph"), "{nobr_md}");
}

#[test]
fn preflight_refuses_synthesized_end_p_and_end_br_floods() {
    for tag in ["</p>", "</br>"] {
        let exact = tag.repeat(MAX_MAIN_CONTENT_ELEMENTS);
        assert!(
            preflight_html(&exact).is_ok(),
            "{tag} at exact element ceiling should pass preflight"
        );
        let over = format!("{exact}{tag}");
        let err = preflight_html(&over)
            .expect_err("synthesized end-tag flood past ceiling must fail preflight");
        assert!(
            err.to_string().contains("preflight refused"),
            "preflight missed synthesized {tag} flood: {err}"
        );

        let page = format!(
            "<html><body>{}</body></html>",
            tag.repeat(MAX_MAIN_CONTENT_ELEMENTS + 10)
        );
        let err = extract_main(&page)
            .expect_err("synthesized end-tag flood must fail before legible builds a DOM");
        assert!(
            err.to_string().contains("preflight refused"),
            "main-content preflight missed synthesized {tag} flood before DOM build: {err}"
        );
    }
}

#[test]
fn exclude_filter_refuses_synthesized_end_p_and_end_br_floods() {
    for tag in ["</p>", "</br>"] {
        let kept_flood = format!(
            "<html><body><nav></nav>{}</body></html>",
            tag.repeat(MAX_MAIN_CONTENT_ELEMENTS + 10)
        );
        let err = extract_with(&["nav"], true, &kept_flood)
            .expect_err("synthesized end-tag flood with exclude_tags must fail before DOM build");
        let msg = err.to_string();
        assert!(
            msg.contains("exclude filter refused"),
            "exclude_tags path missed synthesized {tag} flood before legible: {msg}"
        );

        let dropped_flood = format!(
            "<html><body><nav>{}</nav><article><p>enough prose for selection</p></article></body></html>",
            tag.repeat(MAX_MAIN_CONTENT_ELEMENTS + 10)
        );
        let err = extract_with(&["nav"], true, &dropped_flood).expect_err(
            "synthesized end-tag flood inside excluded subtree must trip filter ceiling",
        );
        let msg = err.to_string();
        assert!(
            msg.contains("exclude filter refused"),
            "exclude filter did not charge synthesized {tag} inside dropped subtree: {msg}"
        );
    }
}

#[test]
fn excluded_tag_precheck_matches_html5_start_tag_spellings() {
    let tags =
        |list: &[&str]| -> Vec<String> { list.iter().map(|tag| (*tag).to_string()).collect() };
    for (html, excluded, expected) in [
        ("<nav>", &["nav"][..], true),
        ("<NAV>", &["nav"][..], true),
        ("<Nav>", &["nAv"][..], true),
        ("<nav class=x>", &["nav"][..], true),
        ("<nav\t>", &["nav"][..], true),
        ("<nav\n>", &["nav"][..], true),
        ("<nav\r>", &["nav"][..], true),
        ("<nav\x0c>", &["nav"][..], true),
        ("<nav/>", &["nav"][..], true),
        ("<nav", &["nav"][..], true),
        ("<navigation>", &["nav"][..], false),
        ("<nav-item>", &["nav"][..], false),
        ("<nav2>", &["nav"][..], false),
        ("</nav>", &["nav"][..], false),
        ("<<nav>", &["nav"][..], true),
        ("<na<nav>", &["nav"][..], true),
        ("<div><nav></div>", &["nav"][..], true),
        ("<div>nav</div>", &["nav"][..], false),
        ("", &["nav"][..], false),
        ("<nav>", &[][..], false),
        ("<span>&lt;nav&gt;</span>", &["nav"][..], false),
        ("<na\u{00e9}v>", &["na\u{00e9}"][..], true),
    ] {
        assert_eq!(
            may_contain_excluded_tag(html, &tags(excluded)),
            expected,
            "html={html:?} excluded={excluded:?}"
        );
    }

    let long_name = format!("x-{}", "a".repeat(69));
    let long_page = format!(
        "<html><body><article>\
         <p>lead paragraph with enough readable prose for article selection.</p>\
         <{long_name}><p>DROP_LONG_CUSTOM_ELEMENT</p></{long_name}>\
         <p>retained trailing paragraph with enough readable prose for article selection.</p>\
         </article></body></html>"
    );
    assert!(may_contain_excluded_tag(
        &long_page,
        &tags(&[long_name.as_str()])
    ));
    let md = extract_with(&[long_name.as_str()], true, &long_page)
        .unwrap()
        .markdown;
    assert!(!md.contains("DROP_LONG_CUSTOM_ELEMENT"), "{md}");
    assert!(md.contains("retained trailing paragraph"), "{md}");
}

#[test]
fn absent_excluded_tags_leave_main_content_extraction_unchanged() {
    let html = "<html><head><title>Literal markup</title></head><body><article>\
        <h1>Literal markup</h1>\
        <p>Lead paragraph with &lt;div&gt; and enough readable prose for article selection.</p>\
        <div><p>Retained malformed sibling with enough readable prose for article selection.</p></div>\
        </article></body></html>";

    let without_exclusions = extract_main(html).unwrap();
    let with_absent_exclusion = extract_with(&["nav"], true, html).unwrap();

    assert_eq!(with_absent_exclusion.title, without_exclusions.title);
    assert_eq!(with_absent_exclusion.markdown, without_exclusions.markdown);
}

#[test]
fn embedded_preflight_enforces_the_same_ceilings_as_standalone_preflight() {
    let open = "<blockquote>".repeat(MAX_MAIN_CONTENT_PREFIX_DEPTH);
    let close = "</blockquote>".repeat(MAX_MAIN_CONTENT_PREFIX_DEPTH);
    let bytes_per_newline = (MAX_MAIN_CONTENT_PREFIX_DEPTH * 2) as u64;
    let over_newlines =
        "\n".repeat((MAX_MAIN_CONTENT_PREFIX_AMPLIFICATION_BYTES / bytes_per_newline + 1) as usize);
    for (label, html, expected) in [
        (
            "heading count",
            format!(
                "<nav></nav>{}",
                "<h1>h</h1>".repeat(MAX_MAIN_CONTENT_HEADINGS + 1)
            ),
            "heading count ceiling exceeded",
        ),
        (
            "meta count",
            format!("<nav></nav>{}", "<meta>".repeat(MAX_MAIN_CONTENT_METAS + 1)),
            "meta count ceiling exceeded",
        ),
        (
            "heading chars",
            format!(
                "<nav></nav><h1>{}</h1>",
                "a".repeat(MAX_MAIN_CONTENT_HEADING_CHARS + 1)
            ),
            "heading or title character ceiling exceeded",
        ),
        (
            "title chars",
            format!(
                "<nav></nav><title>{}</title>",
                "a".repeat(MAX_MAIN_CONTENT_HEADING_CHARS + 1)
            ),
            "heading or title character ceiling exceeded",
        ),
        (
            "prefix depth",
            format!(
                "<nav></nav>{}{}",
                "<blockquote>".repeat(MAX_MAIN_CONTENT_PREFIX_DEPTH + 1),
                "</blockquote>".repeat(MAX_MAIN_CONTENT_PREFIX_DEPTH + 1)
            ),
            "Markdown prefix nesting ceiling exceeded",
        ),
        (
            "prefix amplification",
            format!("<nav></nav>{open}{over_newlines}{close}"),
            "prefix amplification ceiling exceeded",
        ),
    ] {
        let standalone =
            preflight_html(&html).expect_err(&format!("{label}: standalone preflight must refuse"));
        assert!(
            standalone.to_string().contains(expected),
            "{label}: unexpected standalone message: {standalone}"
        );
        let filtered = extract_with(&["nav"], true, &html)
            .expect_err(&format!("{label}: filtered preflight must refuse"));
        let message = filtered.to_string();
        assert!(
            message.contains("preflight refused") && message.contains(expected),
            "{label}: embedded preflight diverged from standalone: {message}"
        );
    }
}

#[test]
fn excluded_heading_end_does_not_hide_an_open_kept_heading_from_preflight() {
    let half = "a".repeat(MAX_MAIN_CONTENT_HEADING_CHARS / 2);
    let page = |tail: &str| {
        format!(
            "<html><body><article>\
             <p>lead paragraph with enough readable prose for article selection.</p>\
             <h1>{half}<h2>DROP_HEADING</h2>{half}{tail}</h1>\
             <p>retained trailing paragraph with enough readable prose for article selection.</p>\
             </article></body></html>"
        )
    };
    let exact = extract_with(&["h2"], true, &page(""))
        .expect("exact kept heading chars with an excluded h2 must extract");
    assert!(
        !exact.markdown.contains("DROP_HEADING"),
        "excluded heading leaked:\n{}",
        exact.markdown
    );

    let err = extract_with(&["h2"], true, &page("b"))
        .expect_err("kept heading chars over the ceiling must refuse preflight");
    assert!(
        err.to_string()
            .contains("preflight refused: heading or title character ceiling exceeded"),
        "{err}"
    );
}

#[test]
fn excluded_subtree_text_and_headings_do_not_trip_preflight() {
    let huge = "a".repeat(MAX_MAIN_CONTENT_HEADING_CHARS + 1);
    let page = format!(
        "<html><body><article>\
         <p>lead paragraph with enough readable prose for article selection.</p>\
         <h1>Short heading<nav>{huge}</nav></h1>\
         <nav>{}</nav>\
         <p>retained trailing paragraph with enough readable prose for article selection.</p>\
         </article></body></html>",
        "<h2>h</h2>".repeat(MAX_MAIN_CONTENT_HEADINGS + 1)
    );
    let md = extract_with(&["nav"], true, &page).unwrap().markdown;
    assert!(md.contains("Short heading"), "{md}");
    assert!(!md.contains(&huge), "excluded subtree text leaked: {md}");
}

#[test]
fn preflight_failure_precedes_the_empty_body_carve_out() {
    let page = |metas: usize| {
        format!(
            "<html><head>{}<title>Photo</title></head><body><p>only prose</p></body></html>",
            "<meta>".repeat(metas)
        )
    };
    let exact = extract_with(&["p"], true, &page(MAX_MAIN_CONTENT_METAS))
        .expect("exact ceilings with an excluded body paragraph keep the empty-body carve-out");
    assert_eq!(exact.markdown, "");

    let err = extract_with(&["p"], true, &page(MAX_MAIN_CONTENT_METAS + 1))
        .expect_err("preflight ceiling violation must precede the empty-body carve-out");
    assert!(
        err.to_string()
            .contains("preflight refused: meta count ceiling exceeded"),
        "{err}"
    );
}

#[test]
fn exclude_filter_closes_a_kept_formatting_tag_tombstoned_inside_a_dropped_subtree() {
    let page = "<html><body><article>\
        <p>lead paragraph with enough readable prose for article selection.</p>\
        <b>KEPT_BOLD<blockquote><i>DROP_IN_I</b>LEAK_IN_I</i>AFTER_I</blockquote>\
        <p>retained trailing paragraph with enough readable prose for article selection.</p>\
        </article></body></html>";
    let md = extract_with(&["i"], true, page).unwrap().markdown;
    assert!(
        !md.contains("DROP_IN_I") && !md.contains("LEAK_IN_I"),
        "excluded formatting descendant text leaked:\n{md}"
    );
    assert!(
        md.contains("**KEPT_BOLD**") && md.contains("> AFTER_I"),
        "kept bold was not closed before the blockquote continuation:\n{md}"
    );
}

#[test]
fn excluded_end_br_does_not_emit_into_the_filtered_document() {
    let page = |aside: &str| {
        format!(
            "<html><body><article>\
             <p>lead paragraph with enough readable prose for article selection.</p>\
             <p>KEPT_TEXT<button><aside>{aside}</aside></button>AFTER_BUTTON</p>\
             <p>retained trailing paragraph with enough readable prose for article selection.</p>\
             </article></body></html>"
        )
    };
    let without = extract_with(&["aside"], true, &page("DROP_IN_ASIDE"))
        .unwrap()
        .markdown;
    let with_br = extract_with(&["aside"], true, &page("DROP_IN_ASIDE</br>LEAK_IN_ASIDE"))
        .unwrap()
        .markdown;
    assert!(!with_br.contains("DROP_IN_ASIDE") && !with_br.contains("LEAK_IN_ASIDE"));
    assert_eq!(
        without, with_br,
        "an end br inside an excluded subtree changed the kept document"
    );

    // HTML5 reprocesses `</br>` as a void `<br>` start tag without closing
    // the open `<p>` or its excluded descendant, so the tail after `</br>`
    // stays dropped just like a literal `<br>` while trailing siblings remain.
    let inline = |span: &str| {
        format!(
            "<html><body><article>\
             <div>lead paragraph with enough readable prose for article selection.</div>\
             <p>KEPT_TEXT<span>{span}</span>AFTER_SPAN</p>\
             <div>AFTER_PARAGRAPH retained trailing paragraph with enough readable prose for article selection.</div>\
             </article></body></html>"
        )
    };
    let span_control = extract_with(&["span"], true, &inline("DROP_IN_SPAN<br>LEAK_AFTER_SPAN"))
        .unwrap()
        .markdown;
    let span_end_br = extract_with(&["span"], true, &inline("DROP_IN_SPAN</br>LEAK_AFTER_SPAN"))
        .unwrap()
        .markdown;
    assert!(
        !span_end_br.contains("DROP_IN_SPAN") && !span_end_br.contains("LEAK_AFTER_SPAN"),
        "excluded span tail after end br leaked:\n{span_end_br}"
    );
    assert!(
        span_end_br.contains("KEPT_TEXT") && span_end_br.contains("AFTER_SPAN"),
        "kept text around excluded span disappeared:\n{span_end_br}"
    );
    assert_eq!(
        span_control, span_end_br,
        "an end br inside an excluded span diverged from a literal <br>"
    );

    let p_control = extract_with(&["p"], true, &inline("DROP_IN_SPAN<br>LEAK_AFTER_SPAN"))
        .unwrap()
        .markdown;
    let p_end_br = extract_with(&["p"], true, &inline("DROP_IN_SPAN</br>LEAK_AFTER_SPAN"))
        .unwrap()
        .markdown;
    assert!(
        !p_end_br.contains("DROP_IN_SPAN")
            && !p_end_br.contains("LEAK_AFTER_SPAN")
            && !p_end_br.contains("AFTER_SPAN"),
        "excluded paragraph tail after end br leaked:\n{p_end_br}"
    );
    assert!(
        p_end_br.contains("AFTER_PARAGRAPH"),
        "trailing content after excluded paragraph disappeared:\n{p_end_br}"
    );
    assert_eq!(
        p_control, p_end_br,
        "an end br inside an excluded paragraph diverged from a literal <br>"
    );
}

#[test]
fn preflight_charges_end_br_inside_paragraph_as_two_elements() {
    let exact = "<p>x</br></p>".repeat(MAX_MAIN_CONTENT_ELEMENTS / 2);
    assert!(
        preflight_html(&exact).is_ok(),
        "exact element ceiling for <p>x</br></p> (2 real DOM elements each) must pass preflight"
    );

    let over = format!("{exact}<p>x</br></p>");
    let err = preflight_html(&over)
        .expect_err("one <p>x</br></p> past the element ceiling must fail preflight");
    assert!(
        err.to_string().contains("element ceiling exceeded"),
        "unexpected preflight error: {err}"
    );
}

#[test]
fn exclude_filter_closes_table_and_template_elements_with_omitted_inner_ends() {
    let article = |middle: &str| {
        format!(
            "<html><body><article>\
             <p>Lead paragraph with enough readable prose for article selection and context.</p>\
             {middle}\
             <p>TRAILING_MARKER paragraph with enough readable prose for article selection and context.</p>\
             </article></body></html>"
        )
    };

    // `</table>` closes omitted `</td>` and `</tr>` for both excluded `table` and `td`.
    let omitted_table = article("<table><tr><td>CELL_MARK</table>");
    for tag in ["table", "td"] {
        let md = extract_with(&[tag], true, &omitted_table).unwrap().markdown;
        assert!(
            !md.contains("CELL_MARK"),
            "excluded {tag} leaked cell text:\n{md}"
        );
        assert!(
            md.contains("TRAILING_MARKER"),
            "excluded {tag} with omitted cell/row closes truncated trailing content:\n{md}"
        );
    }

    // `</template>` closes open special descendants without a scope barrier.
    let template_page = article("<template><tr><td>TEMPLATE_BODY</template>");
    let template_md = extract_with(&["template"], true, &template_page)
        .unwrap()
        .markdown;
    assert!(
        !template_md.contains("TEMPLATE_BODY"),
        "excluded template body leaked:\n{template_md}"
    );
    assert!(
        template_md.contains("TRAILING_MARKER"),
        "excluded template truncated trailing content:\n{template_md}"
    );

    // Explicit `</caption>` closes open descendants, and omitted `</caption>`
    // is closed implicitly by the following `<tr>`.
    for (label, table) in [
        (
            "explicit caption end with nested div",
            "<table><caption><div>CAPTION_BODY</caption><tr><th>Header</th><td>CELL_MARK</td></tr></table>",
        ),
        (
            "omitted caption end before tr",
            "<table><caption>CAPTION_BODY<tr><th>Header</th><td>CELL_MARK</td></tr></table>",
        ),
    ] {
        let md = extract_with(&["caption"], true, &article(table))
            .unwrap()
            .markdown;
        assert!(
            !md.contains("CAPTION_BODY"),
            "{label}: excluded caption leaked:\n{md}"
        );
        assert!(
            md.contains("CELL_MARK"),
            "{label}: table cell after excluded caption disappeared:\n{md}"
        );
        assert!(
            md.contains("TRAILING_MARKER"),
            "{label}: trailing content after excluded caption disappeared:\n{md}"
        );
    }

    // Table rows, sections, cells, and captions with omitted inner closes
    // release their excluded frames cleanly and preserve sibling and trailing content.
    for (label, tag, table, dropped, kept) in [
        (
            "tr with omitted td",
            "tr",
            "<table><tr><td>DROP_TR</table>",
            "DROP_TR",
            None,
        ),
        (
            "tr explicit end with omitted td",
            "tr",
            "<table><tr><td>DROP_TR</tr></table>",
            "DROP_TR",
            None,
        ),
        (
            "th omitted end before sibling td",
            "th",
            "<table><tr><th>DROP_TH<td>KEEP_TD</td></tr></table>",
            "DROP_TH",
            Some("KEEP_TD"),
        ),
        (
            "td omitted end before sibling th",
            "td",
            "<table><tr><td>DROP_TD<th>KEEP_TH</th></tr></table>",
            "DROP_TD",
            Some("KEEP_TH"),
        ),
        (
            "caption omitted end before td",
            "caption",
            "<table><caption>DROP_CAPTION<td>KEEP_TD</td><th>Header</th></tr></table>",
            "DROP_CAPTION",
            Some("KEEP_TD"),
        ),
        (
            "caption omitted end before th",
            "caption",
            "<table><caption>DROP_CAPTION<th>KEEP_TH</th><td>Cell</td></tr></table>",
            "DROP_CAPTION",
            Some("KEEP_TH"),
        ),
        (
            "caption omitted end before col",
            "caption",
            "<table><caption>DROP_CAPTION<col>AFTER_COL<tr><th>Header</th><td>Cell</td></tr></table>",
            "DROP_CAPTION",
            Some("AFTER_COL"),
        ),
        (
            "td omitted end before col",
            "td",
            "<table><tbody><tr><td>DROP_TD<col>AFTER_COL</table>",
            "DROP_TD",
            Some("AFTER_COL"),
        ),
        (
            "tr omitted end before col",
            "tr",
            "<table><tbody><tr><td>DROP_TR<col>AFTER_COL</table>",
            "DROP_TR",
            Some("AFTER_COL"),
        ),
        (
            "tbody omitted end before col",
            "tbody",
            "<table><tbody><tr><td>DROP_TBODY<col>AFTER_COL</table>",
            "DROP_TBODY",
            Some("AFTER_COL"),
        ),
        (
            "thead with omitted th/tr",
            "thead",
            "<table><thead><tr><th>DROP_THEAD<tbody><tr><th>Col</th><td>KEEP_BODY</td></tr></tbody></table>",
            "DROP_THEAD",
            Some("KEEP_BODY"),
        ),
        (
            "thead explicit end with omitted th/tr",
            "thead",
            "<table><thead><tr><th>DROP_THEAD</thead><tbody><tr><th>Col</th><td>KEEP_BODY</td></tr></tbody></table>",
            "DROP_THEAD",
            Some("KEEP_BODY"),
        ),
        (
            "tbody with omitted td/tr",
            "tbody",
            "<table><tbody><tr><td>DROP_TBODY<tfoot><tr><th>Foot</th><td>KEEP_FOOT</td></tr></tfoot></table>",
            "DROP_TBODY",
            Some("KEEP_FOOT"),
        ),
        (
            "tbody explicit end with omitted td/tr",
            "tbody",
            "<table><tbody><tr><td>DROP_TBODY</tbody><tfoot><tr><th>Foot</th><td>KEEP_FOOT</td></tr></tfoot></table>",
            "DROP_TBODY",
            Some("KEEP_FOOT"),
        ),
        (
            "tfoot with omitted td/tr",
            "tfoot",
            "<table><tfoot><tr><td>DROP_TFOOT</table>",
            "DROP_TFOOT",
            None,
        ),
        (
            "tfoot explicit end with omitted td/tr",
            "tfoot",
            "<table><tfoot><tr><td>DROP_TFOOT</tfoot></table>",
            "DROP_TFOOT",
            None,
        ),
    ] {
        let md = extract_with(&[tag], true, &article(table))
            .unwrap()
            .markdown;
        assert!(
            !md.contains(dropped),
            "{label}: excluded {tag} leaked:\n{md}"
        );
        if let Some(expected_cell) = kept {
            assert!(
                md.contains(expected_cell),
                "{label}: kept sibling cell after excluded {tag} disappeared:\n{md}"
            );
        }
        assert!(
            md.contains("TRAILING_MARKER"),
            "{label}: trailing content after excluded {tag} disappeared:\n{md}"
        );
    }
}

#[test]
fn exclude_filter_closes_colgroup_at_html5_column_group_boundaries() {
    let article = |middle: &str| {
        format!(
            "<html><body><article>\
             <p>Lead paragraph with enough readable prose for article selection and context.</p>\
             {middle}\
             <p>TRAILING_MARKER paragraph with enough readable prose for article selection and context.</p>\
             </article></body></html>"
        )
    };
    // HTML5 "in column group" allows only `<col>`, `<template>`, whitespace,
    // and comments inside `<colgroup>`. Exceeding the meta ceiling inside a
    // `<template>` child makes exclusion observable through the public entry:
    // unexcluded extraction fails preflight, while excluded `<colgroup>` drops
    // the `<template>` subtree and succeeds.
    let over_metas = "<meta>".repeat(MAX_MAIN_CONTENT_METAS + 1);

    for (label, table, expected_markers) in [
        (
            "explicit colgroup end with whitespace, col, and template",
            format!(
                "<table><colgroup> \n\t <col><template>{over_metas}</template> </colgroup>\
                 <tr><th>Col</th><td>KEEP_COLGROUP_CELL</td></tr></table>"
            ),
            &["KEEP_COLGROUP_CELL", "TRAILING_MARKER"][..],
        ),
        (
            "omitted colgroup end before tr",
            format!(
                "<table><colgroup><col><template>{over_metas}</template>\
                 <tr><th>Col</th><td>KEEP_COLGROUP_CELL</td></tr></table>"
            ),
            &["KEEP_COLGROUP_CELL", "TRAILING_MARKER"][..],
        ),
        (
            "non-current-node colgroup end inside template stays dropped",
            format!(
                "<table><colgroup><template></colgroup>{over_metas}</template></colgroup>\
                 <tr><th>Col</th><td>KEEP_COLGROUP_CELL</td></tr></table>"
            ),
            &["KEEP_COLGROUP_CELL", "TRAILING_MARKER"][..],
        ),
        (
            "stray col end tag keeps current colgroup open",
            format!(
                "<table><colgroup></col><template>{over_metas}</template></colgroup>\
                 <tr><th>Col</th><td>KEEP_COLGROUP_CELL</td></tr></table>"
            ),
            &["KEEP_COLGROUP_CELL", "TRAILING_MARKER"][..],
        ),
        (
            "stray template end tag keeps current colgroup open",
            format!(
                "<table><colgroup></template><template>{over_metas}</template></colgroup>\
                 <tr><th>Col</th><td>KEEP_COLGROUP_CELL</td></tr></table>"
            ),
            &["KEEP_COLGROUP_CELL", "TRAILING_MARKER"][..],
        ),
        (
            "non-col start tag implicitly closes colgroup before following text",
            format!(
                "<table><colgroup><col><template>{over_metas}</template>\
                 <span>AFTER_START</colgroup>BETWEEN_MARKER_WORDS\
                 <tr><th>Col</th><td>KEPT_CELL</td></tr></table>"
            ),
            &[
                "AFTER_START",
                "BETWEEN_MARKER_WORDS",
                "KEPT_CELL",
                "TRAILING_MARKER",
            ][..],
        ),
        (
            "non-whitespace text implicitly closes colgroup",
            format!(
                "<table><colgroup><template>{over_metas}</template>TEXT_CLOSES_COLGROUP</colgroup>\
                 <tr><th>Col</th><td>KEPT_CELL</td></tr></table>"
            ),
            &["TEXT_CLOSES_COLGROUP", "KEPT_CELL", "TRAILING_MARKER"][..],
        ),
        (
            "stray non-colgroup end tag implicitly closes colgroup",
            format!(
                "<table><colgroup><template>{over_metas}</template></span>AFTER_STRAY_END</colgroup>\
                 <tr><th>Col</th><td>KEPT_CELL</td></tr></table>"
            ),
            &["AFTER_STRAY_END", "KEPT_CELL", "TRAILING_MARKER"][..],
        ),
    ] {
        let page = article(&table);
        let control_err = extract_main(&page)
            .expect_err(&format!("{label}: unexcluded control must trip preflight"));
        assert!(
            control_err
                .to_string()
                .contains("meta count ceiling exceeded"),
            "{label}: unexpected control error: {control_err}"
        );

        let md = extract_with(&["colgroup"], true, &page)
            .unwrap_or_else(|err| panic!("{label}: excluded colgroup failed: {err}"))
            .markdown;
        for marker in expected_markers {
            assert!(
                md.contains(marker),
                "{label}: expected marker {marker:?} missing from:\n{md}"
            );
        }
    }
}

#[test]
fn exclude_filter_keeps_frame_mirror_aligned_when_colgroup_pop_coincides_with_tombstone() {
    let article = |middle: &str| {
        format!(
            "<html><body><article>\
             <p>Lead paragraph with enough readable prose for article selection and context.</p>\
             {middle}\
             <p>TRAILING_MARKER paragraph with enough readable prose for article selection and context.</p>\
             </article></body></html>"
        )
    };
    let over_metas = "<meta>".repeat(MAX_MAIN_CONTENT_METAS + 1);

    for (label, fragment, expected_markers) in [
        (
            "nested anchor start pops excluded colgroup and tombstones outer anchor",
            format!(
                "<a href=\"/outer\">OUTER_TEXT<table><colgroup><template>{over_metas}</template>\
                 <a href=\"/inner\">INNER_TEXT</a>AFTER_INNER</table>"
            ),
            &["OUTER_TEXT", "INNER_TEXT", "AFTER_INNER", "TRAILING_MARKER"][..],
        ),
        (
            "formatting end tag pops excluded colgroup and tombstones outer bold",
            format!("<b><div><colgroup><template>{over_metas}</template></b>AFTER_END_B</div>"),
            &["AFTER_END_B", "TRAILING_MARKER"][..],
        ),
        (
            "form end tag pops excluded colgroup and tombstones outer form",
            format!(
                "<form><div><colgroup><template>{over_metas}</template></form></div>\
                 <p>AFTER_END_FORM</p>"
            ),
            &["AFTER_END_FORM", "TRAILING_MARKER"][..],
        ),
    ] {
        let page = article(&fragment);
        let control_err = extract_main(&page)
            .expect_err(&format!("{label}: unexcluded control must trip preflight"));
        assert!(
            control_err
                .to_string()
                .contains("meta count ceiling exceeded"),
            "{label}: unexpected control error: {control_err}"
        );

        let md = extract_with(&["colgroup"], true, &page)
            .unwrap_or_else(|err| panic!("{label}: excluded colgroup failed: {err}"))
            .markdown;
        for marker in expected_markers {
            assert!(
                md.contains(marker),
                "{label}: expected marker {marker:?} missing from:\n{md}"
            );
        }
    }

    // Tokens immediately after a tombstoning `</form>` still inside its open
    // `<div>` must no longer be treated as dropped by the popped `<colgroup>`.
    let after_form_metas = article(&format!("<form><div><colgroup></form>{over_metas}</div>"));
    let err = extract_with(&["colgroup"], true, &after_form_metas)
        .expect_err("kept metas immediately after </form> must trip embedded preflight");
    assert!(
        err.to_string()
            .contains("preflight refused: meta count ceiling exceeded"),
        "unexpected error for kept metas after tombstoned form: {err}"
    );

    for (label, tag, fragment) in [
        (
            "excluded bold tombstoned on end tag after colgroup",
            "b",
            "<b><div>DROP_BEFORE<colgroup></b>LEAK_AFTER</div>",
        ),
        (
            "excluded form tombstoned on end tag after colgroup",
            "form",
            "<form><div>DROP_BEFORE<colgroup></form>LEAK_AFTER</div>",
        ),
    ] {
        let md = extract_with(&[tag], true, &article(fragment))
            .unwrap_or_else(|err| panic!("{label}: excluded {tag} failed: {err}"))
            .markdown;
        assert!(
            !md.contains("DROP_BEFORE") && !md.contains("LEAK_AFTER"),
            "{label}: excluded descendant text leaked:\n{md}"
        );
        assert!(
            md.contains("TRAILING_MARKER"),
            "{label}: trailing content after excluded {tag} disappeared:\n{md}"
        );
    }
}

#[test]
fn exclude_filter_respects_table_and_template_scope_barriers() {
    let article = |middle: &str| {
        format!(
            "<html><body><article>\
             <p>Lead paragraph with enough readable prose for article selection and context.</p>\
             {middle}\
             <p>TRAILING_MARKER paragraph with enough readable prose for article selection and context.</p>\
             </article></body></html>"
        )
    };

    // `</td>` inside a nested table must not close an outer excluded `<td>`.
    let nested_table_td = article(
        "<table><tr><td>DROP_OUTER<table></td>STILL_OUTER</table>DROP_AFTER_INNER</td>\
         <th>KEEP_HEADER_CELL</th></tr></table>",
    );
    let md = extract_with(&["td"], true, &nested_table_td)
        .unwrap()
        .markdown;
    assert!(
        !md.contains("DROP_OUTER")
            && !md.contains("STILL_OUTER")
            && !md.contains("DROP_AFTER_INNER"),
        "nested-table </td> closed outer excluded <td>:\n{md}"
    );
    assert!(md.contains("KEEP_HEADER_CELL"), "{md}");
    assert!(md.contains("TRAILING_MARKER"), "{md}");

    // `</td>` inside `<template>` must not close an outer excluded `<td>`.
    let template_td = article(
        "<table><tr><td>DROP_OUTER<template></td>STILL_OUTER</template>DROP_AFTER_TEMPLATE</td>\
         <th>KEEP_HEADER_CELL</th></tr></table>",
    );
    let md = extract_with(&["td"], true, &template_td).unwrap().markdown;
    assert!(
        !md.contains("DROP_OUTER")
            && !md.contains("STILL_OUTER")
            && !md.contains("DROP_AFTER_TEMPLATE"),
        "template </td> closed outer excluded <td>:\n{md}"
    );
    assert!(md.contains("KEEP_HEADER_CELL"), "{md}");
    assert!(md.contains("TRAILING_MARKER"), "{md}");

    // Inner `</table>` closes only the nested table and keeps outer excluded
    // `<table>` text dropped until the outer `</table>`.
    let nested_table = article(
        "<table><tr><td>DROP_OUTER<table><tr><td>DROP_INNER</table>STILL_OUTER</td></tr></table>",
    );
    let md = extract_with(&["table"], true, &nested_table)
        .unwrap()
        .markdown;
    assert!(
        !md.contains("DROP_OUTER") && !md.contains("DROP_INNER") && !md.contains("STILL_OUTER"),
        "inner </table> prematurely closed outer excluded <table>:\n{md}"
    );
    assert!(md.contains("TRAILING_MARKER"), "{md}");

    // A nested `<table>` inside `<caption>` stays nested and does not close the
    // enclosing excluded `<caption>`.
    let table_in_caption = article(
        "<table><caption>DROP_CAPTION<table><tr><td>DROP_INNER</table>STILL_CAPTION</caption>\
         <tr><th>Header</th><td>KEEP_CELL</td></tr></table>",
    );
    let md = extract_with(&["caption"], true, &table_in_caption)
        .unwrap()
        .markdown;
    assert!(
        !md.contains("DROP_CAPTION") && !md.contains("DROP_INNER") && !md.contains("STILL_CAPTION"),
        "table inside caption prematurely closed outer excluded <caption>:\n{md}"
    );
    assert!(md.contains("KEEP_CELL"), "{md}");
    assert!(md.contains("TRAILING_MARKER"), "{md}");

    // HTML5 table scope checks only HTML `html`/`table`/`template` barriers and
    // ignores foreign integration points, so `</table>` closes an excluded
    // table across an open `<svg><foreignObject>` and preserves following content.
    let foreign_in_table =
        article("<table><tr><td>DROP_IN_CELL<svg><foreignObject></table>AFTER_MARK");
    let md = extract_with(&["table"], true, &foreign_in_table)
        .unwrap()
        .markdown;
    assert!(
        !md.contains("DROP_IN_CELL"),
        "excluded table content before foreignObject leaked:\n{md}"
    );
    assert!(
        md.contains("AFTER_MARK"),
        "foreignObject blocked </table> from closing an excluded table:\n{md}"
    );
    assert!(md.contains("TRAILING_MARKER"), "{md}");
}
