//! The zero-DOM streaming link extractor: element scope, document order,
//! attribute decoding, HTML5 context rules, base URL and scheme resolution,
//! fail-closed truncation, budget boundaries, and feed-window stability.

use super::*;

fn options(base_url: Option<&str>) -> HtmlLinksOptions {
    HtmlLinksOptions::new(base_url).expect("test base URL is valid")
}

fn extract(html: &str) -> HtmlLinksResult {
    html_links(html.as_bytes(), &HtmlLinksOptions::default()).unwrap()
}

fn extract_with_base(html: &str, base_url: Option<&str>) -> HtmlLinksResult {
    html_links(html.as_bytes(), &options(base_url)).unwrap()
}

#[test]
fn links_emit_a_and_area_in_document_order_with_duplicates() {
    let result = extract_with_base(
        "<html><head><link rel=\"stylesheet\" href=\"/style.css\">\
         <base href=\"https://example.com/base/\"><title>T</title></head>\
         <body>\
         <a href=\"/one\" rel=\"nofollow\" title=\"First\"> One &amp;  Two </a>\
         <area href=\"/map\" alt=\" Map \">\
         <a href=\"/one\">dup</a>\
         <a name=\"anchor\">no href</a>\
         <a href=\"\">empty</a>\
         <area href=\"/noalt\">\
         </body></html>",
        None,
    );
    assert_eq!(
        result.base_url.as_deref(),
        Some("https://example.com/base/")
    );
    assert!(!result.entries_truncated);
    assert!(!result.text_truncated);
    assert_eq!(result.links.len(), 5);
    assert_eq!(
        result.links[0],
        HtmlLink {
            tag: "a",
            text: "One & Two".into(),
            href: "/one".into(),
            resolved_href: Some("https://example.com/one".into()),
            rel: Some("nofollow".into()),
            title: Some("First".into()),
        }
    );
    assert_eq!(
        result.links[1],
        HtmlLink {
            tag: "area",
            text: "Map".into(),
            href: "/map".into(),
            resolved_href: Some("https://example.com/map".into()),
            rel: None,
            title: None,
        }
    );
    assert_eq!(result.links[2].href, "/one");
    assert_eq!(result.links[2].text, "dup");
    assert_eq!(result.links[3].href, "");
    assert_eq!(result.links[3].text, "empty");
    assert_eq!(
        result.links[3].resolved_href.as_deref(),
        Some("https://example.com/base/")
    );
    assert_eq!(result.links[4].tag, "area");
    assert_eq!(result.links[4].text, "");
    assert_eq!(
        result.links[4].resolved_href.as_deref(),
        Some("https://example.com/noalt")
    );
}

#[test]
fn uppercase_html_tags_and_attributes_emit_links() {
    let result = extract("<A HREF=\"/up\" REL=\"nofollow\" TITLE=\"Up\">Up</A>");
    assert_eq!(result.links.len(), 1);
    let link = &result.links[0];
    assert_eq!(link.tag, "a");
    assert_eq!(link.text, "Up");
    assert_eq!(link.href, "/up");
    assert_eq!(link.rel.as_deref(), Some("nofollow"));
    assert_eq!(link.title.as_deref(), Some("Up"));
}

#[test]
fn rel_and_title_distinguish_absent_from_empty_and_attributes_decode_once() {
    let result = extract(
        "<a href=\"/x?a=1&amp;b=2&reg=3\" rel=\"\" title=\"\">A&amp;amp;B</a>\
         <a href=\"/y?copy=&copy=1&amp;z=2\">second</a>",
    );
    let first = &result.links[0];
    assert_eq!(first.href, "/x?a=1&b=2&reg=3");
    assert_eq!(first.text, "A&amp;B");
    assert_eq!(first.rel.as_deref(), Some(""));
    assert_eq!(first.title.as_deref(), Some(""));
    let second = &result.links[1];
    assert_eq!(second.href, "/y?copy=&copy=1&z=2");
    assert_eq!(second.rel, None);
    assert_eq!(second.title, None);
}

#[test]
fn nested_anchors_close_outer_and_area_inside_anchor_keeps_document_order() {
    let result = extract(
        "<a href=\"/outer\">one<a href=\"/inner\">two</a>three</a>\
         <area href=\"/after\" alt=\"after\">\
         <a href=\"/x\">four<area href=\"/mid\" alt=\"mid\">five</a>",
    );
    let pairs: Vec<(&str, &str, &str)> = result
        .links
        .iter()
        .map(|link| (link.tag, link.text.as_str(), link.href.as_str()))
        .collect();
    assert_eq!(
        pairs,
        vec![
            ("a", "one", "/outer"),
            ("a", "two", "/inner"),
            ("area", "after", "/after"),
            ("a", "fourfive", "/x"),
            ("area", "mid", "/mid"),
        ]
    );
}

#[test]
fn nested_anchors_beyond_table_scope_resume_the_outer_anchor_text() {
    let result =
        extract("<a href=\"/outer\">one<table><a href=\"/inner\">two</a>three</table>four</a>");

    let pairs: Vec<(&str, &str)> = result
        .links
        .iter()
        .map(|link| (link.href.as_str(), link.text.as_str()))
        .collect();
    assert_eq!(pairs, vec![("/outer", "onetwothree"), ("/inner", "two")]);

    let with_text_after_barrier =
        extract("<a href=\"/outer\">one<table><a>two</a>three</table>four</a>");
    let outer = &with_text_after_barrier.links[0];
    assert_eq!(outer.href, "/outer");
    assert_eq!(outer.text, "onetwothree");

    let deep = extract(&format!(
        "{}<a href=\"/outer\">one<table><a href=\"/inner\">two</a>three</table>four</a>",
        "<span>".repeat(300)
    ));
    let pairs: Vec<(&str, &str)> = deep
        .links
        .iter()
        .map(|link| (link.href.as_str(), link.text.as_str()))
        .collect();
    assert_eq!(pairs, vec![("/outer", "onetwothree"), ("/inner", "two")]);
}

#[test]
fn nested_anchors_beyond_foreign_integration_scope_resume_until_it_closes() {
    let result = extract(
        "<a href=\"/outer\">one<svg><foreignObject><a href=\"/inner\">two</a>three</foreignObject></svg>four</a>",
    );

    let pairs: Vec<(&str, &str)> = result
        .links
        .iter()
        .map(|link| (link.href.as_str(), link.text.as_str()))
        .collect();
    assert_eq!(pairs, vec![("/outer", "onetwothree"), ("/inner", "two")]);
}

#[test]
fn out_of_scope_anchor_end_tags_wait_for_the_scope_barrier() {
    let result = extract("<a href=\"/outer\">one<table>two</a>three</table>four</a>");
    assert_eq!(result.links.len(), 1);
    assert_eq!(result.links[0].href, "/outer");
    assert_eq!(result.links[0].text, "onetwothreefour");
}

#[test]
fn an_anchor_without_href_still_closes_an_open_anchor() {
    let outer = extract("<a>outer<a href=\"/inner\">inner</a></a>");
    assert_eq!(outer.links.len(), 1);
    assert_eq!(outer.links[0].href, "/inner");
    assert_eq!(outer.links[0].text, "inner");

    let closed = extract("<a href=\"/x\">a<a>nohref</a>b</a>");
    assert_eq!(closed.links.len(), 1);
    assert_eq!(closed.links[0].href, "/x");
    assert_eq!(closed.links[0].text, "a");
}

#[test]
fn form_end_tags_do_not_close_a_descendant_anchor() {
    let result = extract("<form><a href=\"/x\">one</form>two</a>");

    assert_eq!(result.links.len(), 1);
    assert_eq!(result.links[0].href, "/x");
    assert_eq!(result.links[0].text, "onetwo");
}

#[test]
fn form_start_tags_close_an_open_paragraph_and_its_descendant_anchor() {
    let result = extract("<p><a href=\"/x\">one<form>two</form>three</a>");

    assert_eq!(result.links.len(), 1);
    assert_eq!(result.links[0].href, "/x");
    assert_eq!(result.links[0].text, "one");
}

#[test]
fn nested_button_starts_close_the_previous_buttons_descendant_anchor() {
    let result = extract("<button><a href=\"/x\">one<button>two</a>");

    assert_eq!(result.links.len(), 1);
    assert_eq!(result.links[0].href, "/x");
    assert_eq!(result.links[0].text, "one");
}

#[test]
fn end_br_tags_leave_an_open_paragraph_and_its_descendant_anchor_open() {
    let result = extract("<p><a href=\"/x\">one</br>two</a>");

    assert_eq!(result.links.len(), 1);
    assert_eq!(result.links[0].href, "/x");
    assert_eq!(result.links[0].text, "onetwo");
}

#[test]
fn nested_nobr_starts_close_the_previous_nobrs_descendant_anchor() {
    let result = extract("<nobr><a href=\"/x\">one<nobr>two</a>");

    assert_eq!(result.links.len(), 1);
    assert_eq!(result.links[0].href, "/x");
    assert_eq!(result.links[0].text, "one");
}

#[test]
fn self_closing_non_void_html_starts_still_participate_in_scope() {
    let result = extract("<button/><a href=\"/x\">one<button>two</a>");

    assert_eq!(result.links.len(), 1);
    assert_eq!(result.links[0].href, "/x");
    assert_eq!(result.links[0].text, "one");
}

#[test]
fn deep_nested_containers_preserve_the_following_link() {
    let exact = format!(
        "{}<a href=\"/x\">x</a>",
        "<div>".repeat(MAX_HTML_LINKS_OPEN_FRAMES - 1)
    );
    let result = extract(&exact);

    assert_eq!(result.links.len(), 1);
    assert_eq!(result.links[0].href, "/x");
    assert_eq!(result.links[0].text, "x");
}

#[test]
fn open_element_stack_ceiling_fails_closed_at_exact_boundary() {
    // Exactly MAX_HTML_LINKS_OPEN_FRAMES open containers succeeds; one more
    // open frame refuses fail-closed instead of amplifying memory.
    let exact_divs = "<div>".repeat(MAX_HTML_LINKS_OPEN_FRAMES);
    assert!(html_links(exact_divs.as_bytes(), &HtmlLinksOptions::default()).is_ok());

    let over_divs = format!("{exact_divs}<div>");
    let err = html_links(over_divs.as_bytes(), &HtmlLinksOptions::default())
        .unwrap_err()
        .to_string();
    assert!(err.contains("open element stack"), "{err}");

    let over_with_link = format!("{exact_divs}<a href=\"/x\">x</a>");
    let err = html_links(over_with_link.as_bytes(), &HtmlLinksOptions::default())
        .unwrap_err()
        .to_string();
    assert!(err.contains("open element stack"), "{err}");

    // Barrier chains (`<a href=x><object>`) genuinely nest in HTML5 and are
    // bounded by the same ceiling.
    let exact_barriers = "<a href=x><object>".repeat(MAX_HTML_LINKS_OPEN_FRAMES / 2);
    assert!(html_links(exact_barriers.as_bytes(), &HtmlLinksOptions::default()).is_ok());
    let over_barriers = format!("{exact_barriers}<a href=x>");
    assert!(html_links(over_barriers.as_bytes(), &HtmlLinksOptions::default()).is_err());

    // Flat `<table>` start tags close the preceding table in table scope and
    // stay shallow, while tables nested inside cells still enforce the ceiling.
    let flat_tables = "<table>".repeat(MAX_HTML_LINKS_OPEN_FRAMES + 4);
    assert!(
        html_links(flat_tables.as_bytes(), &HtmlLinksOptions::default()).is_ok(),
        "flat <table> start tags must not trip the html_links frame ceiling"
    );
    let flat_closed_cell_tables =
        "<table><tr><td>x</td></tr>".repeat(MAX_HTML_LINKS_OPEN_FRAMES + 4);
    assert!(
        html_links(
            flat_closed_cell_tables.as_bytes(),
            &HtmlLinksOptions::default()
        )
        .is_ok(),
        "flat tables with closed cells and omitted </table> must not trip the frame ceiling"
    );
    let nested_cell_tables = "<table><td>".repeat(MAX_HTML_LINKS_OPEN_FRAMES / 2 + 1);
    assert!(
        html_links(nested_cell_tables.as_bytes(), &HtmlLinksOptions::default()).is_err(),
        "tables genuinely nested inside cells must still trip the frame ceiling"
    );

    // Foreign elements nested inside `<template>` only grow `HtmlContextStack`
    // and are bounded by the same ceiling.
    let exact_template_foreign = format!(
        "<template><svg>{}",
        "<g>".repeat(MAX_HTML_LINKS_OPEN_FRAMES - 2)
    );
    assert!(
        html_links(
            exact_template_foreign.as_bytes(),
            &HtmlLinksOptions::default()
        )
        .is_ok()
    );
    let over_template_foreign = format!("{exact_template_foreign}<g>");
    assert!(
        html_links(
            over_template_foreign.as_bytes(),
            &HtmlLinksOptions::default()
        )
        .is_err()
    );

    // Properly closed elements and reclaimed trailing tombstones never
    // accumulate toward the ceiling.
    let flat_closed = format!(
        "{}<a href=\"/ok\">ok</a>",
        "<a><div></a></div>".repeat(MAX_HTML_LINKS_OPEN_FRAMES * 3)
    );
    let flat = extract(&flat_closed);
    assert_eq!(flat.links.len(), 1);
    assert_eq!(flat.links[0].href, "/ok");
}

#[test]
fn deep_scoped_anchor_removals_leave_no_stray_links() {
    for (unit, reps) in [
        ("<a><div>", MAX_HTML_LINKS_OPEN_FRAMES / 2),
        ("<a><div><blockquote>", MAX_HTML_LINKS_OPEN_FRAMES / 3),
    ] {
        let html = unit.repeat(reps);
        let result = extract(&html);

        assert!(result.links.is_empty(), "unit: {unit}");
    }

    // A top-of-stack `</form>` pops cleanly rather than leaving a mismatched
    // tombstone on the mirrored frame stack before a subsequent anchor removal.
    let form_pop = extract("<a><div><form></form><a href=\"/after\">after</a>");
    assert_eq!(form_pop.links.len(), 1);
    assert_eq!(form_pop.links[0].href, "/after");
    assert_eq!(form_pop.links[0].text, "after");
}

#[test]
fn foreign_end_tag_after_nested_foreign_subtree_keeps_following_links() {
    let got = extract("<svg><foreignObject><div><svg><rect></div><a href=\"/x\">x</a>");
    let pairs: Vec<(&str, &str)> = got
        .links
        .iter()
        .map(|link| (link.text.as_str(), link.href.as_str()))
        .collect();
    assert_eq!(
        pairs,
        vec![("x", "/x")],
        "the `<a>` after `</div>` is an ordinary HTML link in HTML5/browsers"
    );

    // Generic HTML end tags also pop non-special nested foreign frames.
    let generic = extract("<svg><foreignObject><span><svg><rect></span><a href=\"/g\">g</a>");
    assert_eq!(
        generic
            .links
            .iter()
            .map(|l| (l.text.as_str(), l.href.as_str()))
            .collect::<Vec<_>>(),
        vec![("g", "/g")]
    );

    // A nested foreign integration point (`foreignObject`) is a real HTML5
    // default-scope barrier, so `</div>` does not cross it; the inner
    // integration point still parses `<a href="/inner">` as HTML.
    let inner_barrier = extract(
        "<svg><foreignObject><div><svg><foreignObject></div><a href=\"/inner\">inner</a>\
         </foreignObject></svg></div></foreignObject></svg><a href=\"/outer\">outer</a>",
    );
    assert_eq!(
        inner_barrier
            .links
            .iter()
            .map(|l| (l.text.as_str(), l.href.as_str()))
            .collect::<Vec<_>>(),
        vec![("inner", "/inner"), ("outer", "/outer")]
    );

    // Adoption-agency middle removal inside an integration point does not
    // leave a stale HTML frame blocking `</foreignObject>` after `</div>`.
    let adoption = extract(
        "<svg><foreignObject><b><div></b></div></foreignObject>\
         <a href=\"/foreign\">foreign</a></svg><a href=\"/real\">real</a>",
    );
    assert_eq!(
        adoption
            .links
            .iter()
            .map(|l| (l.text.as_str(), l.href.as_str()))
            .collect::<Vec<_>>(),
        vec![("real", "/real")]
    );
}

#[test]
fn stray_foreign_end_tags_after_closed_svg_or_math_do_not_close_open_anchors() {
    let baseline = extract_with_base(
        "<a href=\"/x\">one</svg>two</a>",
        Some("https://e.example/"),
    );
    assert_eq!(baseline.links[0].text, "onetwo");

    let after_svg = extract_with_base(
        "<svg></svg><a href=\"/x\">one</svg>two</a>",
        Some("https://e.example/"),
    );
    assert_eq!(after_svg.links[0].text, "onetwo");

    let after_math = extract_with_base(
        "<math></math><a href=\"/x\">one</math>two</a>",
        Some("https://e.example/"),
    );
    assert_eq!(after_math.links[0].text, "onetwo");

    let after_breakout = extract_with_base(
        "<svg><p></p><a href=\"/x\">one</svg>two</a>",
        Some("https://e.example/"),
    );
    assert_eq!(after_breakout.links[0].text, "onetwo");
}

#[test]
fn deep_stack_list_form_and_tombstone_end_tags_preserve_following_links() {
    let deep = 2_000;
    let list_html = format!(
        "{}{}<a href=\"/li\">li</a>",
        "<div>".repeat(deep),
        "<li></li>".repeat(10_000),
    );
    let list_res = extract(&list_html);
    assert_eq!(list_res.links.len(), 1);
    assert_eq!(list_res.links[0].href, "/li");
    assert_eq!(list_res.links[0].text, "li");

    let def_html = format!(
        "{}{}<a href=\"/dl\">dl</a>",
        "<div>".repeat(deep),
        "<dt></dt><dd></dd>".repeat(10_000),
    );
    let def_res = extract(&def_html);
    assert_eq!(def_res.links.len(), 1);
    assert_eq!(def_res.links[0].href, "/dl");
    assert_eq!(def_res.links[0].text, "dl");

    let form_html = format!(
        "{}{}<a href=\"/form\">form</a>",
        "<b>".repeat(deep),
        "</form>".repeat(10_000),
    );
    let form_res = extract(&form_html);
    assert_eq!(form_res.links.len(), 1);
    assert_eq!(form_res.links[0].href, "/form");
    assert_eq!(form_res.links[0].text, "form");

    let heading_tombstone_html = format!(
        "{}{}<a href=\"/h1\">h1</a>",
        "<a><div></a></div>".repeat(10_000),
        "<h1>".repeat(10_000),
    );
    let heading_res = extract(&heading_tombstone_html);
    assert_eq!(heading_res.links.len(), 1);
    assert_eq!(heading_res.links[0].href, "/h1");
    assert_eq!(heading_res.links[0].text, "h1");

    let optgroup_tombstone_html = format!(
        "{}<option>{}<a href=\"/opt\">opt</a>",
        "<a><div></a></div>".repeat(10_000),
        "</optgroup>".repeat(10_000),
    );
    let optgroup_res = extract(&optgroup_tombstone_html);
    assert_eq!(optgroup_res.links.len(), 1);
    assert_eq!(optgroup_res.links[0].href, "/opt");
    assert_eq!(optgroup_res.links[0].text, "opt");
}

#[test]
fn queued_ready_slot_overflow_reports_exact_truncation_at_scale() {
    let barriers = 40usize;
    let queued_slots = 40_000usize;
    let mut page = String::with_capacity(2 * 1024 * 1024 + queued_slots * 14 + 2048);
    page.push_str("<a href=A0>");
    for index in 0..barriers {
        page.push_str("<object><a href=B");
        page.push_str(&index.to_string());
        page.push('>');
    }
    page.push_str(&"t".repeat(2 * 1024 * 1024));
    for _ in 0..queued_slots {
        page.push_str("<a href></a>");
    }
    for _ in 1..barriers {
        page.push_str("</object>");
    }
    page.push('x');

    let result = extract(&page);
    assert!(result.entries_truncated);
    assert!(result.text_truncated);
    assert_eq!(result.links[0].href, "A0");
    assert_eq!(result.links[0].text.len(), 2 * 1024 * 1024 + 1);
    assert!(result.links.len() < barriers + queued_slots);
}

#[test]
fn select_anchors_follow_the_live_in_body_rules() {
    let result = extract(
        "<select><option><a href=\"/opt\">Opt</a></option></select>\
         <select><div><a href=\"/in\">in</a></div></select>",
    );
    let pairs: Vec<(&str, &str)> = result
        .links
        .iter()
        .map(|link| (link.text.as_str(), link.href.as_str()))
        .collect();
    assert_eq!(pairs, vec![("Opt", "/opt"), ("in", "/in")]);
}

#[test]
fn comments_raw_text_templates_and_foreign_content_never_emit_links() {
    let traps = [
        "<!-- <a href=\"/fake\">fake</a> --><a href=\"/real\">real</a>",
        "<script>var s = '<a href=\"/fake\">fake</a>';</script><a href=\"/real\">real</a>",
        "<style>/* <a href=\"/fake\">fake</a> */</style><a href=\"/real\">real</a>",
        "<textarea><a href=\"/fake\">fake</a></textarea><a href=\"/real\">real</a>",
        "<title><a href=\"/fake\">fake</a></title><a href=\"/real\">real</a>",
        "<xmp><a href=\"/fake\">fake</a></xmp><a href=\"/real\">real</a>",
        "<iframe><a href=\"/fake\">fake</a></iframe><a href=\"/real\">real</a>",
        "<noembed><a href=\"/fake\">fake</a></noembed><a href=\"/real\">real</a>",
        "<noframes><a href=\"/fake\">fake</a></noframes><a href=\"/real\">real</a>",
        "<noscript><a href=\"/fake\">fake</a></noscript><a href=\"/real\">real</a>",
        "<template><a href=\"/fake\">fake</a></template><a href=\"/real\">real</a>",
        "<svg><a href=\"/fake\">fake</a></svg><a href=\"/real\">real</a>",
        "<svg><g><a href=\"/fake\">fake</a></g></svg><a href=\"/real\">real</a>",
        "<math><a href=\"/fake\">fake</a></math><a href=\"/real\">real</a>",
        "<math><mrow><a href=\"/fake\">fake</a></mrow></math><a href=\"/real\">real</a>",
        "<SVG><A HREF=\"/fake\">fake</A></SVG><a href=\"/real\">real</a>",
        "<!-- <a href=\"/fake\">fake</a><base href=\"https://fake.example/\"> -->\
         <base href=\"https://real.example/\"><a href=\"/real\">real</a>",
    ];
    for trap in traps {
        let result = extract(trap);
        assert_eq!(result.links.len(), 1, "trap: {trap}");
        assert_eq!(result.links[0].href, "/real", "trap: {trap}");
        assert_eq!(result.links[0].text, "real", "trap: {trap}");
    }

    let plaintext = extract("<plaintext><a href=\"/fake\">fake</a>");
    assert!(plaintext.links.is_empty());
}

#[test]
fn anchor_text_excludes_script_style_template_and_foreign_content() {
    let result = extract(
        "<a href=\"/x\">one<script>two</script><style>three</style>\
         <template>four</template><svg>five</svg><math>six</math>seven</a>",
    );
    assert_eq!(result.links[0].text, "oneseven");
}

#[test]
fn foreign_integration_points_emit_html_links() {
    let cases = [
        "<svg><foreignObject><a href=\"/in\">in</a></foreignObject></svg>",
        "<svg><desc><a href=\"/in\">in</a></desc></svg>",
        "<svg><title><a href=\"/in\">in</a></title></svg>",
        "<math><mtext><a href=\"/in\">in</a></mtext></math>",
        "<math><mi><a href=\"/in\">in</a></mi></math>",
        "<math><annotation-xml encoding=\"text/html\"><a href=\"/in\">in</a></annotation-xml></math>",
        "<math><annotation-xml encoding=\"application/xhtml+xml\"><a href=\"/in\">in</a></annotation-xml></math>",
        "<svg><p><a href=\"/in\">in</a>",
    ];
    for html in cases {
        let result = extract(html);
        assert_eq!(result.links.len(), 1, "html: {html}");
        assert_eq!(result.links[0].href, "/in", "html: {html}");
        assert_eq!(result.links[0].text, "in", "html: {html}");
    }
}

#[test]
fn foreign_breakout_stops_at_annotation_xml_html_integration_point() {
    let result = extract(
        "<math><annotation-xml encoding=\"text/html\"><svg><p></p></annotation-xml>\
         <a href=\"/foreign\">foreign</a></math><a href=\"/real\">real</a>",
    );

    let pairs: Vec<(&str, &str)> = result
        .links
        .iter()
        .map(|link| (link.text.as_str(), link.href.as_str()))
        .collect();
    assert_eq!(pairs, vec![("real", "/real")]);
}

#[test]
fn html_end_tags_stop_at_special_html_elements_inside_foreign_integration_points() {
    let result = extract(
        "<svg><foreignObject><span><div></span></foreignObject>\
         <a href=\"/x\">x</a></svg><a href=\"/y\">y</a>",
    );

    let pairs: Vec<(&str, &str)> = result
        .links
        .iter()
        .map(|link| (link.text.as_str(), link.href.as_str()))
        .collect();
    assert_eq!(pairs, vec![("x", "/x"), ("y", "/y")]);
}

#[test]
fn foreign_html_named_elements_are_not_html_special_barriers() {
    for depth in [0, 300] {
        let html = format!(
            "{}<svg><foreignObject><span><a href=\"/x\">one<svg><address></span><p>two</foreignObject></svg><a href=\"/y\">y</a>",
            "<span>".repeat(depth)
        );
        let result = extract(&html);

        assert_eq!(result.links.len(), 2);
        assert_eq!(result.links[0].href, "/x");
        assert_eq!(result.links[0].text, "one", "depth {depth}");
        assert_eq!(result.links[1].href, "/y");
    }
}

#[test]
fn foreign_end_tags_ignore_inert_starts_and_close_across_ordinary_elements() {
    let inert_start = extract(
        "<svg><foreignObject><span><caption></span></foreignObject>\
         <a href=\"/x\">x</a></svg><a href=\"/y\">y</a>",
    );
    assert_eq!(
        inert_start
            .links
            .iter()
            .map(|link| link.href.as_str())
            .collect::<Vec<_>>(),
        vec!["/y"]
    );

    let ordinary_children = extract(
        "<svg><foreignObject><span><em></span></foreignObject>\
         <a href=\"/x\">x</a></svg><a href=\"/y\">y</a>",
    );
    assert_eq!(
        ordinary_children
            .links
            .iter()
            .map(|link| link.href.as_str())
            .collect::<Vec<_>>(),
        vec!["/y"]
    );
}

#[test]
fn deep_unmatched_end_tags_do_not_hide_following_links() {
    let result = extract(&format!(
        "{}{}{}<a href=\"/x\">x</a>",
        "<span>".repeat(300),
        "</not-open>".repeat(300),
        "</div>".repeat(300)
    ));

    assert_eq!(result.links.len(), 1);
    assert_eq!(result.links[0].href, "/x");
    assert_eq!(result.links[0].text, "x");
}

#[test]
fn table_end_tags_keep_their_specific_scope_rule_in_foreign_content() {
    let result = extract(
        "<svg><foreignObject><table><div></table></foreignObject>\
         <a href=\"/x\">x</a></svg><a href=\"/y\">y</a>",
    );

    assert_eq!(
        result
            .links
            .iter()
            .map(|link| link.href.as_str())
            .collect::<Vec<_>>(),
        vec!["/y"]
    );
}

#[test]
fn table_end_tag_closes_omitted_cell_and_row_barriers_for_enclosing_anchor() {
    let result = extract("<a href=\"/outer\">one<table><tr><td>two</a>three</table>four</a>five");

    assert_eq!(result.links.len(), 1);
    assert_eq!(result.links[0].href, "/outer");
    assert_eq!(result.links[0].text, "onetwothreefour");
}

#[test]
fn colgroup_implicit_close_keeps_frame_mirror_aligned_across_tombstones() {
    for (label, html, expected) in [
        (
            "nested anchor start pops colgroup and tombstones outer anchor",
            "<a href=\"/outer\">one<table><colgroup><a href=\"/inner\">two</a>three</table>",
            vec![("/outer", "onetwothree"), ("/inner", "two")],
        ),
        (
            "anchor end tag pops colgroup and tombstones anchor above special block",
            "<a href=\"/outer\">one<div><colgroup></a>two</div><a href=\"/after\">after</a>",
            vec![("/outer", "one"), ("/after", "after")],
        ),
        (
            "form end tag pops colgroup and tombstones form while keeping descendant anchor",
            "<form><a href=\"/outer\">one<div><colgroup></form>two</a><a href=\"/after\">after</a>",
            vec![("/outer", "onetwo"), ("/after", "after")],
        ),
        (
            "formatting end tag pops colgroup and tombstones bold while keeping descendant anchor",
            "<b><a href=\"/outer\">one<div><colgroup></b>two</a><a href=\"/after\">after</a>",
            vec![("/outer", "onetwo"), ("/after", "after")],
        ),
    ] {
        let result = extract(html);
        let pairs: Vec<(&str, &str)> = result
            .links
            .iter()
            .map(|link| (link.href.as_str(), link.text.as_str()))
            .collect();
        assert_eq!(pairs, expected, "{label}");
    }
}

#[test]
fn base_url_validation_rejects_bad_caller_values() {
    assert!(HtmlLinksOptions::new(None).is_ok());
    for valid in [
        "https://example.com/a/b",
        "http://example.com",
        "HTTP://Example.COM:8080/x",
    ] {
        let options = HtmlLinksOptions::new(Some(valid)).unwrap();
        assert!(options.base_url().is_some(), "{valid}");
    }
    for invalid in [
        "example.com/a",
        "/root/",
        "",
        "ftp://example.com/",
        "javascript:alert(1)",
        "data:text/plain,x",
        "mailto:a@example.com",
        "tel:+123",
        "file:///tmp/x",
        "https://",
        "http://[::1",
    ] {
        let err = HtmlLinksOptions::new(Some(invalid))
            .unwrap_err()
            .to_string();
        assert!(err.contains("base_url"), "{invalid}: {err}");
    }

    let built = HtmlLinksOptions::default()
        .with_max_bytes(12)
        .with_max_links(7);
    assert_eq!(built.max_bytes(), Some(12));
    assert_eq!(built.max_links(), Some(7));
    assert!(built.base_url().is_none());
}

#[test]
fn base_resolution_prefers_the_first_http_base_and_falls_back() {
    // A late base applies uniformly to links captured before it.
    let late = extract("<a href=\"rel\">x</a><base href=\"https://late.example/dir/\">");
    assert_eq!(late.base_url.as_deref(), Some("https://late.example/dir/"));
    assert_eq!(
        late.links[0].resolved_href.as_deref(),
        Some("https://late.example/dir/rel")
    );

    // The first `<base href>` wins; later ones are ignored.
    let first = extract(
        "<base href=\"https://first.example/\"><base href=\"https://second.example/\">\
         <a href=\"x\">x</a>",
    );
    assert_eq!(first.base_url.as_deref(), Some("https://first.example/"));
    assert_eq!(
        first.links[0].resolved_href.as_deref(),
        Some("https://first.example/x")
    );

    // A `<base>` without `href` does not consume the slot.
    let target_only = extract(
        "<base target=\"_blank\"><base href=\"https://second.example/\"><a href=\"x\">x</a>",
    );
    assert_eq!(
        target_only.base_url.as_deref(),
        Some("https://second.example/")
    );
    assert_eq!(
        target_only.links[0].resolved_href.as_deref(),
        Some("https://second.example/x")
    );

    // An invalid or disallowed first base falls back to the caller fallback
    // and never tries a later `<base>`.
    for bad in ["http://[bad", "javascript:alert(1)", "ftp://bad.example/"] {
        let html = format!(
            "<base href=\"{bad}\"><base href=\"https://second.example/\"><a href=\"c\">x</a>"
        );
        let result = extract_with_base(&html, Some("https://caller.example/a/b"));
        assert_eq!(
            result.base_url.as_deref(),
            Some("https://caller.example/a/b"),
            "{bad}"
        );
        assert_eq!(
            result.links[0].resolved_href.as_deref(),
            Some("https://caller.example/a/c"),
            "{bad}"
        );
    }

    // A relative document base resolves against the caller fallback.
    let relative = extract_with_base(
        "<base href=\"../sub/\"><a href=\"d\">x</a>",
        Some("https://caller.example/a/b"),
    );
    assert_eq!(
        relative.base_url.as_deref(),
        Some("https://caller.example/sub/")
    );
    assert_eq!(
        relative.links[0].resolved_href.as_deref(),
        Some("https://caller.example/sub/d")
    );

    // No caller fallback plus a relative or non-HTTP base leaves links
    // unresolved while keeping their raw hrefs.
    for html in [
        "<base href=\"relative/\"><a href=\"x\">x</a>",
        "<base href=\"mailto:a@example.com\"><a href=\"x\">x</a>",
        "<base href=\"http://[bad\"><a href=\"x\">x</a>",
    ] {
        let result = extract(html);
        assert_eq!(result.base_url, None, "{html}");
        assert_eq!(result.links[0].href, "x", "{html}");
        assert_eq!(result.links[0].resolved_href, None, "{html}");
    }

    // The caller base alone is reported even when no `<base>` exists.
    let caller_only = extract_with_base("<a href=\"x\">x</a>", Some("https://caller.example/"));
    assert_eq!(
        caller_only.base_url.as_deref(),
        Some("https://caller.example/")
    );
    assert_eq!(
        caller_only.links[0].resolved_href.as_deref(),
        Some("https://caller.example/x")
    );

    // Template and foreign-content `<base>` elements are ignored.
    let ignored = extract_with_base(
        "<template><base href=\"https://t.example/\"></template>\
         <svg><base href=\"https://f.example/\"></svg>\
         <base href=\"https://real.example/\"><a href=\"x\">x</a>",
        None,
    );
    assert_eq!(ignored.base_url.as_deref(), Some("https://real.example/"));
    assert_eq!(
        ignored.links[0].resolved_href.as_deref(),
        Some("https://real.example/x")
    );
    let foreign_only = extract_with_base(
        "<svg><base href=\"https://f.example/\"></svg><a href=\"x\">x</a>",
        Some("https://caller.example/"),
    );
    assert_eq!(
        foreign_only.base_url.as_deref(),
        Some("https://caller.example/")
    );
    assert_eq!(
        foreign_only.links[0].resolved_href.as_deref(),
        Some("https://caller.example/x")
    );
}

#[test]
fn html_bases_in_selects_and_foreign_integration_points_resolve_links() {
    for html in [
        "<select><base href=\"https://select.example/\"><a href=\"x\">x</a></select>",
        "<svg><foreignObject><base href=\"https://integration.example/\"></foreignObject></svg>\
         <a href=\"x\">x</a>",
    ] {
        let result = extract(html);
        assert_eq!(result.links.len(), 1, "html: {html}");
        assert_eq!(result.links[0].href, "x", "html: {html}");
        assert_eq!(
            result.links[0].resolved_href.as_deref(),
            Some(if html.starts_with("<select>") {
                "https://select.example/x"
            } else {
                "https://integration.example/x"
            }),
            "html: {html}"
        );
    }
}

#[test]
fn resolved_href_allows_http_https_mailto_and_tel_only() {
    let hrefs = [
        "https://other.example/x",
        "/relative",
        "mailto:user@example.com",
        "tel:+15551234",
        "javascript:alert(1)",
        "data:text/html,hi",
        "vbscript:msgbox(1)",
        "file:///etc/passwd",
        "blob:https://base.example/abc",
        "http://[bad",
        "//cdn.example/x",
        "#frag",
        "urn:isbn:1234",
    ];
    let html: String = hrefs
        .iter()
        .map(|href| format!("<a href=\"{href}\">x</a>"))
        .collect();
    let result = extract_with_base(&html, Some("https://base.example/dir/page"));
    let resolved: Vec<Option<&str>> = result
        .links
        .iter()
        .map(|link| link.resolved_href.as_deref())
        .collect();
    assert_eq!(
        resolved,
        vec![
            Some("https://other.example/x"),
            Some("https://base.example/relative"),
            Some("mailto:user@example.com"),
            Some("tel:+15551234"),
            None,
            None,
            None,
            None,
            None,
            None,
            Some("https://cdn.example/x"),
            Some("https://base.example/dir/page#frag"),
            None,
        ]
    );
    for (link, raw) in result.links.iter().zip(hrefs) {
        assert_eq!(link.href, raw);
    }

    let no_base = extract(
        "<a href=\"https://ok.example/x\">x</a>\
         <a href=\"mailto:a@example.com\">x</a>\
         <a href=\"/rel\">x</a>\
         <a href=\"#frag\">x</a>\
         <a href=\"ftp://ftp.example/x\">x</a>",
    );
    let resolved: Vec<Option<&str>> = no_base
        .links
        .iter()
        .map(|link| link.resolved_href.as_deref())
        .collect();
    assert_eq!(
        resolved,
        vec![
            Some("https://ok.example/x"),
            Some("mailto:a@example.com"),
            None,
            None,
            None,
        ]
    );
}

#[test]
fn metadata_fields_are_capped_and_truncated_hrefs_never_resolve() {
    let long_href = format!("https://example.com/{}", "a".repeat(32768));
    let result = extract(&format!("<a href=\"{long_href}\">x</a>"));
    let link = &result.links[0];
    assert_eq!(link.href.chars().count(), DEFAULT_STRUCTURE_FIELD_CHARS);
    assert!(link.href.starts_with("https://example.com/"));
    assert_eq!(link.resolved_href, None);
    assert!(result.text_truncated);
    assert!(!result.entries_truncated);

    let exact_href = format!(
        "https://example.com/{}",
        "a".repeat(DEFAULT_STRUCTURE_FIELD_CHARS - "https://example.com/".len())
    );
    assert_eq!(
        exact_href.chars().count(),
        DEFAULT_STRUCTURE_FIELD_CHARS,
        "exact-cap href"
    );
    let exact = extract(&format!("<a href=\"{exact_href}\">x</a>"));
    assert_eq!(exact.links[0].href, exact_href);
    assert_eq!(
        exact.links[0].resolved_href.as_deref(),
        Some(exact_href.as_str())
    );
    assert!(!exact.text_truncated);

    let long_rel = "r".repeat(DEFAULT_STRUCTURE_FIELD_CHARS + 1);
    let long_title = "t".repeat(DEFAULT_STRUCTURE_FIELD_CHARS + 1);
    let capped = extract(&format!(
        "<a href=\"/ok\" rel=\"{long_rel}\" title=\"{long_title}\">x</a>"
    ));
    let link = &capped.links[0];
    assert_eq!(
        link.rel.as_deref().unwrap().chars().count(),
        DEFAULT_STRUCTURE_FIELD_CHARS
    );
    assert_eq!(
        link.title.as_deref().unwrap().chars().count(),
        DEFAULT_STRUCTURE_FIELD_CHARS
    );
    assert_eq!(link.resolved_href, None, "no base means relative stays raw");
    assert!(capped.text_truncated);
    assert!(!capped.entries_truncated);
}

#[test]
fn truncated_first_base_consumes_its_slot_and_falls_back() {
    let long_base = format!("https://doc.example/{}", "b".repeat(33000));
    let html = format!(
        "<base href=\"{long_base}\"><base href=\"https://second.example/\">\
         <a href=\"x\">x</a>"
    );
    let with_fallback = extract_with_base(&html, Some("https://fallback.example/dir/"));
    assert!(with_fallback.text_truncated);
    assert_eq!(
        with_fallback.base_url.as_deref(),
        Some("https://fallback.example/dir/")
    );
    assert_eq!(
        with_fallback.links[0].resolved_href.as_deref(),
        Some("https://fallback.example/dir/x")
    );

    let without_fallback = extract(&html);
    assert!(without_fallback.text_truncated);
    assert_eq!(without_fallback.base_url, None);
    assert_eq!(without_fallback.links[0].resolved_href, None);
}

#[test]
fn resolved_urls_over_the_field_cap_or_text_budget_become_none() {
    // The base URL fits the field cap exactly, but resolving one more scalar
    // makes the resolved URL exceed it.
    let base = format!(
        "https://example.com/{}",
        "b".repeat(DEFAULT_STRUCTURE_FIELD_CHARS - "https://example.com/".len() - 1)
    ) + "/";
    assert_eq!(base.chars().count(), DEFAULT_STRUCTURE_FIELD_CHARS);
    let result = extract_with_base("<a href=\"x\">x</a>", Some(&base));
    assert_eq!(result.base_url.as_deref(), Some(base.as_str()));
    assert_eq!(result.links[0].href, "x");
    assert_eq!(result.links[0].resolved_href, None);
    assert!(result.text_truncated);
    assert!(!result.entries_truncated);

    // A resolved URL that exceeds the remaining text budget is dropped whole
    // and charges only the text flag, not an entry omission.
    let budget = StructureBudget::with_ceilings(5, 20);
    let result = html_links_with_budget(
        b"<a href=\"/a\">x</a>",
        &options(Some("https://e.example/")),
        budget,
    );
    assert_eq!(result.links.len(), 1);
    assert_eq!(result.links[0].resolved_href, None);
    assert!(result.text_truncated);
    assert!(!result.entries_truncated);

    // Exactly enough remaining text admits the resolved URL: the href entry
    // costs 1 byte, leaving exactly the 18 bytes of the base URL.
    let budget = StructureBudget::with_ceilings(5, 19);
    let result = html_links_with_budget(
        b"<a href=\"\">x</a>",
        &options(Some("https://e.example/")),
        budget,
    );
    assert_eq!(
        result.links[0].resolved_href.as_deref(),
        Some("https://e.example/")
    );
    assert!(!result.text_truncated);
    assert!(!result.entries_truncated);

    // Resolved URLs charge the shared text budget once per link without
    // consuming another entry slot, so a late resolved URL that no longer
    // fits becomes None while both entries stay admitted.
    let budget = StructureBudget::with_ceilings(10, 30);
    let result = html_links_with_budget(
        b"<a href=\"/a\"></a><a href=\"/b\"></a>",
        &options(Some("https://e.example/")),
        budget,
    );
    assert_eq!(result.links.len(), 2);
    assert_eq!(
        result.links[0].resolved_href.as_deref(),
        Some("https://e.example/a")
    );
    assert_eq!(result.links[1].resolved_href, None);
    assert_eq!(result.links[1].href, "/b");
    assert!(result.text_truncated);
    assert!(!result.entries_truncated);
}

#[test]
fn max_links_exact_boundaries_and_late_base_continuation() {
    let two = "<a href=\"/a\">one</a><a href=\"/b\">two</a>";
    let exact = html_links(
        two.as_bytes(),
        &HtmlLinksOptions::default().with_max_links(2),
    )
    .unwrap();
    assert_eq!(exact.links.len(), 2);
    assert!(!exact.entries_truncated);
    assert!(!exact.text_truncated);

    let over = html_links(
        format!("{two}<a href=\"/c\">three</a>").as_bytes(),
        &HtmlLinksOptions::default().with_max_links(2),
    )
    .unwrap();
    assert_eq!(over.links.len(), 2);
    assert!(over.entries_truncated);
    assert!(!over.text_truncated);

    // Reaching the cap before the first `<base href>` continues the scan so
    // the retained links still resolve against the late base.
    let late_base = html_links(
        "<a href=\"a\">1</a><a href=\"b\">2</a><a href=\"c\">3</a>\
         <base href=\"https://late.example/dir/\">"
            .as_bytes(),
        &HtmlLinksOptions::default().with_max_links(2),
    )
    .unwrap();
    assert_eq!(late_base.links.len(), 2);
    assert!(late_base.entries_truncated);
    assert_eq!(
        late_base.base_url.as_deref(),
        Some("https://late.example/dir/")
    );
    assert_eq!(
        late_base.links[0].resolved_href.as_deref(),
        Some("https://late.example/dir/a")
    );
    assert_eq!(
        late_base.links[1].resolved_href.as_deref(),
        Some("https://late.example/dir/b")
    );

    // A base already seen allows the scan to settle once the cap is hit.
    let early_base = html_links(
        b"<base href=\"https://base.example/\"><a href=a>1</a><a href=b>2</a>\
          <a href=c>3</a>",
        &HtmlLinksOptions::default().with_max_links(2),
    )
    .unwrap();
    assert_eq!(early_base.links.len(), 2);
    assert!(early_base.entries_truncated);
    assert_eq!(
        early_base.links[1].resolved_href.as_deref(),
        Some("https://base.example/b")
    );

    // An area inside the retained anchor is observed in document order: the
    // enclosing anchor costs one slot, so cap 1 keeps the anchor and truncates
    // the area, while cap 2 keeps both in order.
    let nested = "<base href=\"https://base.example/\">\
                  <a href=\"outer\">one<area href=\"mid\" alt=\"m\">two</a>";
    let cap_one = html_links(
        nested.as_bytes(),
        &HtmlLinksOptions::default().with_max_links(1),
    )
    .unwrap();
    assert_eq!(cap_one.links.len(), 1);
    assert_eq!(cap_one.links[0].href, "outer");
    assert_eq!(cap_one.links[0].text, "onetwo");
    assert_eq!(
        cap_one.links[0].resolved_href.as_deref(),
        Some("https://base.example/outer")
    );
    assert!(cap_one.entries_truncated);
    assert!(!cap_one.text_truncated);

    let cap_two = html_links(
        nested.as_bytes(),
        &HtmlLinksOptions::default().with_max_links(2),
    )
    .unwrap();
    assert_eq!(cap_two.links.len(), 2);
    assert_eq!(cap_two.links[0].href, "outer");
    assert_eq!(cap_two.links[1].href, "mid");
    assert!(!cap_two.entries_truncated);

    // Rust callers can pass zero; every observed link truncates cleanly.
    let zero = html_links(
        two.as_bytes(),
        &HtmlLinksOptions::default().with_max_links(0),
    )
    .unwrap();
    assert!(zero.links.is_empty());
    assert!(zero.entries_truncated);
    let zero_empty = html_links(
        b"<p>none</p>",
        &HtmlLinksOptions::default().with_max_links(0),
    )
    .unwrap();
    assert!(zero_empty.links.is_empty());
    assert!(!zero_empty.entries_truncated);

    // A suspended outer anchor holds the earlier entry slot across a scope
    // barrier, so the cap keeps the outer link and truncates the inner one.
    let nested_barrier = html_links(
        b"<a href=\"/outer\">one<table><a href=\"/inner\">two</a>three</table></a>",
        &HtmlLinksOptions::default().with_max_links(1),
    )
    .unwrap();
    assert_eq!(nested_barrier.links.len(), 1);
    assert_eq!(nested_barrier.links[0].href, "/outer");
    assert_eq!(nested_barrier.links[0].text, "onetwothree");
    assert!(nested_barrier.entries_truncated);
    assert!(!nested_barrier.text_truncated);

    // Values above the hard cap are accepted without raising, and the hard cap
    // of 200,000 entries still bounds the result.
    let huge = HtmlLinksOptions::default().with_max_links(10_000_000);
    assert_eq!(huge.max_links(), Some(10_000_000));
    let accepted = html_links(b"<a href=x>x</a>", &huge).unwrap();
    assert_eq!(accepted.links.len(), 1);
    assert!(!accepted.entries_truncated);
}

#[test]
fn max_links_ignores_inadmissible_and_excluded_elements_past_the_cap() {
    let inadmissible = "<a href=\"/kept\">kept</a><a>no href</a><area alt=\"no href\">\
                        <template><a href=\"/template\">template</a></template>\
                        <svg><a href=\"/foreign\">foreign</a></svg>";
    let result = html_links(
        inadmissible.as_bytes(),
        &HtmlLinksOptions::default().with_max_links(1),
    )
    .unwrap();
    assert_eq!(result.links.len(), 1);
    assert_eq!(result.links[0].href, "/kept");
    assert!(!result.entries_truncated);

    let with_second_link = format!("{inadmissible}<a href=\"/second\">second</a>");
    let result = html_links(
        with_second_link.as_bytes(),
        &HtmlLinksOptions::default().with_max_links(1),
    )
    .unwrap();
    assert_eq!(result.links.len(), 1);
    assert!(result.entries_truncated);
}

#[test]
fn the_hard_entry_cap_bounds_links_beyond_200000() {
    let html = "<a href=h></a>".repeat(MAX_STRUCTURE_ENTRIES + 1);
    let result = html_links(
        html.as_bytes(),
        &HtmlLinksOptions::default().with_max_links(usize::MAX),
    )
    .unwrap();
    assert_eq!(result.links.len(), MAX_STRUCTURE_ENTRIES);
    assert!(result.entries_truncated);
    assert!(!result.text_truncated);
}

#[test]
fn the_shared_budget_pins_the_text_boundary_and_stops_at_first_omission() {
    let opts = HtmlLinksOptions::default();

    let fits = html_links_with_budget(
        b"<a href=\"ab\">cde</a><a href=\"f\">g</a>",
        &opts,
        StructureBudget::with_ceilings(10, 10),
    );
    assert_eq!(fits.links.len(), 2);
    assert!(!fits.entries_truncated);
    assert!(!fits.text_truncated);

    let exact = html_links_with_budget(
        b"<a href=\"ab\">cde</a><a href=\"f\">g</a>",
        &opts,
        StructureBudget::with_ceilings(10, 5),
    );
    assert_eq!(exact.links.len(), 1);
    assert!(exact.entries_truncated);
    assert!(exact.text_truncated);

    let stop = html_links_with_budget(
        b"<a href=\"ab\">cd</a><a href=\"efgh\">i</a><a href=\"j\">k</a>",
        &opts,
        StructureBudget::with_ceilings(10, 8),
    );
    assert_eq!(stop.links.len(), 1);
    assert_eq!(stop.links[0].href, "ab");
    assert!(stop.entries_truncated);
    assert!(stop.text_truncated);

    let zero_cost = html_links_with_budget(
        b"<a href=\"\"></a>",
        &opts,
        StructureBudget::with_ceilings(10, 0),
    );
    assert_eq!(zero_cost.links.len(), 1);
    assert!(!zero_cost.entries_truncated);
    assert!(!zero_cost.text_truncated);

    let zero_cost_metadata = html_links_with_budget(
        b"<a href=\"x\"></a>",
        &opts,
        StructureBudget::with_ceilings(10, 0),
    );
    assert!(zero_cost_metadata.links.is_empty());
    assert!(zero_cost_metadata.entries_truncated);
    assert!(zero_cost_metadata.text_truncated);

    let entry_cap = html_links_with_budget(
        b"<a href=\"a\">1</a><a href=\"b\">2</a><a href=\"c\">3</a>",
        &opts,
        StructureBudget::with_ceilings(2, 1_000),
    );
    assert_eq!(entry_cap.links.len(), 2);
    assert!(entry_cap.entries_truncated);
    assert!(!entry_cap.text_truncated);

    let anchor_text_overflow = html_links_with_budget(
        b"<a href=\"a\">0123456789</a><a href=\"b\">x</a>",
        &opts,
        StructureBudget::with_ceilings(10, 4),
    );
    assert!(anchor_text_overflow.links.is_empty());
    assert!(anchor_text_overflow.entries_truncated);
    assert!(anchor_text_overflow.text_truncated);

    let overflow_after_admitted = html_links_with_budget(
        b"<a href=\"a\">ok</a><a href=\"b\">0123456789</a><a href=\"c\">z</a>",
        &opts,
        StructureBudget::with_ceilings(10, 6),
    );
    assert_eq!(overflow_after_admitted.links.len(), 1);
    assert_eq!(overflow_after_admitted.links[0].href, "a");
    assert!(overflow_after_admitted.entries_truncated);
    assert!(overflow_after_admitted.text_truncated);

    let pending_area_budget_omission = html_links_with_budget(
        b"<a href=\"a\">one<area href=\"b\" alt=\"toolong\"></a>",
        &opts,
        StructureBudget::with_ceilings(10, 8),
    );
    assert_eq!(pending_area_budget_omission.links.len(), 1);
    assert_eq!(pending_area_budget_omission.links[0].href, "a");
    assert!(pending_area_budget_omission.entries_truncated);
    assert!(pending_area_budget_omission.text_truncated);

    let standalone_area_budget = html_links_with_budget(
        b"<area href=\"ab\" alt=\"cde\">",
        &opts,
        StructureBudget::with_ceilings(10, 4),
    );
    assert!(standalone_area_budget.links.is_empty());
    assert!(standalone_area_budget.entries_truncated);
    assert!(standalone_area_budget.text_truncated);

    let standalone_area_overflow = html_links_with_budget(
        b"<area href=\"a\" alt=\"long\">",
        &opts,
        StructureBudget::with_ceilings(10, 2),
    );
    assert!(standalone_area_overflow.links.is_empty());
    assert!(standalone_area_overflow.entries_truncated);
    assert!(standalone_area_overflow.text_truncated);

    let pending_area_text_overflow = html_links_with_budget(
        b"<a href=\"a\">x<area href=\"b\" alt=\"0123456789\">y</a>",
        &opts,
        StructureBudget::with_ceilings(10, 5),
    );
    assert_eq!(pending_area_text_overflow.links.len(), 1);
    assert_eq!(pending_area_text_overflow.links[0].href, "a");
    assert_eq!(pending_area_text_overflow.links[0].text, "xy");
    assert!(pending_area_text_overflow.entries_truncated);
    assert!(pending_area_text_overflow.text_truncated);

    let suspended_inner_budget_omission = html_links_with_budget(
        b"<a href=\"a\">x<table><a href=\"b\">1234</a>y</table></a>",
        &opts,
        StructureBudget::with_ceilings(10, 7),
    );
    assert_eq!(suspended_inner_budget_omission.links.len(), 1);
    assert_eq!(suspended_inner_budget_omission.links[0].href, "a");
    assert_eq!(suspended_inner_budget_omission.links[0].text, "x1234y");
    assert!(suspended_inner_budget_omission.entries_truncated);
    assert!(suspended_inner_budget_omission.text_truncated);

    let later_ready_budget_omission = html_links_with_budget(
        b"<a href=\"a\">x<table><a href=\"b\">12</a><a href=\"c\">34</a>y</table></a>",
        &opts,
        StructureBudget::with_ceilings(10, 10),
    );
    let retained: Vec<(&str, &str)> = later_ready_budget_omission
        .links
        .iter()
        .map(|link| (link.href.as_str(), link.text.as_str()))
        .collect();
    assert_eq!(retained, vec![("a", "x1234y"), ("b", "12")]);
    assert!(later_ready_budget_omission.entries_truncated);
    assert!(later_ready_budget_omission.text_truncated);
}

#[test]
fn tokens_across_the_8k_feed_boundary_produce_identical_results() {
    let prefix = "x";
    let body = "<a href=\"/p?x=1&amp;y=2\">café &reg; &amp;amp; ok</a>\
                <base href=\"https://ex.example/dir/\">";
    let expected_text = "café ® &amp; ok";
    let expected_resolved = "https://ex.example/p?x=1&y=2";
    for shift in 0..=40usize {
        let pad = prefix.repeat(FEED_CHUNK - body.len() + shift);
        let html = format!("{pad}{body}");
        let result = extract(&html);
        assert_eq!(result.links.len(), 1, "shift {shift}");
        let link = &result.links[0];
        assert_eq!(link.href, "/p?x=1&y=2", "shift {shift}");
        assert_eq!(link.text, expected_text, "shift {shift}");
        assert_eq!(
            link.resolved_href.as_deref(),
            Some(expected_resolved),
            "shift {shift}"
        );
        assert_eq!(
            result.base_url.as_deref(),
            Some("https://ex.example/dir/"),
            "shift {shift}"
        );
    }

    // A multibyte character straddling the feed boundary is never split.
    for pad_len in [FEED_CHUNK - 1, FEED_CHUNK - 2, FEED_CHUNK - 3] {
        let pad = format!("{}é", "x".repeat(pad_len));
        let html = format!("{pad}<a href=\"/u\">é</a>");
        let result = extract(&html);
        assert_eq!(result.links.len(), 1, "pad {pad_len}");
        assert_eq!(result.links[0].text, "é", "pad {pad_len}");
    }

    // A transcoded UTF-16LE document with BOM goes through the same bounded
    // decode windows and resolves identically.
    let document = format!(
        "<!DOCTYPE html><html><body>{}<a href=\"/p?x=1&amp;y=2\">café &reg;</a>\
         <base href=\"https://ex.example/dir/\"></body></html>",
        "x".repeat(9_000)
    );
    let mut bytes = vec![0xFF, 0xFE];
    for unit in document.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let result = html_links(&bytes, &HtmlLinksOptions::default()).unwrap();
    assert_eq!(result.links.len(), 1);
    assert_eq!(result.links[0].text, "café ®");
    assert_eq!(
        result.links[0].resolved_href.as_deref(),
        Some("https://ex.example/p?x=1&y=2")
    );
}

#[test]
fn max_bytes_binds_before_the_scan() {
    let html = b"<a href=\"/x\">x</a>";
    let exact = html_links(
        html,
        &HtmlLinksOptions::default().with_max_bytes(html.len()),
    )
    .unwrap();
    assert_eq!(exact.links.len(), 1);

    let err = html_links(
        html,
        &HtmlLinksOptions::default().with_max_bytes(html.len() - 1),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("ceiling"), "{err}");
    assert!(err.contains("max_bytes"), "{err}");

    let zero = html_links(b"", &HtmlLinksOptions::default().with_max_bytes(0))
        .unwrap_err()
        .to_string();
    assert!(zero.contains("max_bytes"), "{zero}");
}

#[test]
fn empty_input_and_caller_base_report_cleanly() {
    let empty = extract("");
    assert!(empty.links.is_empty());
    assert_eq!(empty.base_url, None);
    assert!(!empty.entries_truncated);
    assert!(!empty.text_truncated);

    let with_base = extract_with_base("<!-- nothing -->", Some("https://example.com"));
    assert!(with_base.links.is_empty());
    assert_eq!(with_base.base_url.as_deref(), Some("https://example.com/"));
    assert!(!with_base.entries_truncated);
    assert!(!with_base.text_truncated);
}

#[test]
fn anchor_text_normalizes_controls_whitespace_and_nul() {
    let result = extract("<a href=x>a\0b\tc\x7fd\r\ne</a>");
    assert_eq!(result.links[0].text, "a\u{fffd}b c d e");

    let area = extract("<area href=x alt=\"  A\tB\x7fC  \">");
    assert_eq!(area.links[0].text, "A B C");
}

#[test]
fn template_links_and_base_are_ignored_while_outer_anchor_text_resumes() {
    let result = extract_with_base(
        "<a href=\"/x\">one<template><a href=\"/y\">two</a>\
         <base href=\"https://template.example/\"></template>three</a>\
         <base href=\"https://real.example/\"><a href=\"rel\">z</a>",
        None,
    );
    assert_eq!(result.links.len(), 2);
    assert_eq!(result.links[0].text, "onethree");
    assert_eq!(
        result.links[0].resolved_href.as_deref(),
        Some("https://real.example/x")
    );
    assert_eq!(
        result.links[1].resolved_href.as_deref(),
        Some("https://real.example/rel")
    );
}
