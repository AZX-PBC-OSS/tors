//! PPTX PresentationML package extraction: presentation order, slide
//! provenance, grouped-shape preorder traversal, and selected-part behaviour.

use super::super::super::pptx_images::slide_xml_passes;
use super::fixtures::*;
use super::*;

const PPTX_P_NS: &str = "http://schemas.openxmlformats.org/presentationml/2006/main";
const PPTX_A_NS: &str = "http://schemas.openxmlformats.org/drawingml/2006/main";
const PPTX_R_NS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const PPTX_V_NS: &str = "urn:schemas-microsoft-com:vml";
const PPTX_IMAGE_REL: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/image";
const PPTX_SLIDE_REL: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide";
const PPTX_LAYOUT_REL: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout";
const PPTX_MASTER_REL: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster";
const PPTX_NOTES_REL: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/notesSlide";
const PPTX_VIDEO_REL: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/video";

const PPTX_CONTENT_TYPES: &[u8] = b"<?xml version=\"1.0\"?>\
<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
<Default Extension=\"xml\" ContentType=\"application/xml\"/>\
<Default Extension=\"png\" ContentType=\"image/png\"/>\
<Default Extension=\"jpeg\" ContentType=\"image/jpeg\"/>\
</Types>";

const PPTX_ROOT_RELS: &[u8] = b"<?xml version=\"1.0\"?>\
<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"ppt/presentation.xml\"/>\
</Relationships>";

fn presentation_xml(slide_rids: &[&str]) -> String {
    let ids: String = slide_rids
        .iter()
        .enumerate()
        .map(|(index, rid)| format!("<p:sldId id=\"{}\" r:id=\"{rid}\"/>", 256 + index))
        .collect();
    format!(
        "<?xml version=\"1.0\"?><p:presentation xmlns:p=\"{PPTX_P_NS}\" xmlns:r=\"{PPTX_R_NS}\"><p:sldIdLst>{ids}</p:sldIdLst></p:presentation>"
    )
}

fn slide_xml(name: Option<&str>, shapes: &str) -> String {
    let name_attr = match name {
        Some(name) => format!(" name=\"{name}\""),
        None => String::new(),
    };
    format!(
        "<?xml version=\"1.0\"?><p:sld xmlns:p=\"{PPTX_P_NS}\" xmlns:a=\"{PPTX_A_NS}\" xmlns:r=\"{PPTX_R_NS}\" xmlns:v=\"{PPTX_V_NS}\"><p:cSld{name_attr}><p:spTree>{shapes}</p:spTree></p:cSld></p:sld>"
    )
}

fn title_shape(placeholder: &str, text: &str) -> String {
    format!(
        "<p:sp><p:nvSpPr><p:cNvPr id=\"2\" name=\"Title\"/><p:cNvSpPr/><p:nvPr><p:ph type=\"{placeholder}\"/></p:nvPr></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:t>{text}</a:t></a:r></a:p></p:txBody></p:sp>"
    )
}

fn picture_xml(rid: &str, descr_attr: &str) -> String {
    format!(
        "<p:pic><p:nvPicPr><p:cNvPr id=\"4\" name=\"Picture\"{descr_attr}/><p:cNvPicPr/><p:nvPr/></p:nvPicPr><p:blipFill><a:blip r:embed=\"{rid}\"/></p:blipFill><p:spPr/></p:pic>"
    )
}

fn group_xml(children: &str) -> String {
    format!(
        "<p:grpSp><p:nvGrpSpPr><p:cNvPr id=\"7\" name=\"Group\"/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/>{children}</p:grpSp>"
    )
}

fn standard_pptx_entries(presentation: &str) -> Vec<(String, u16, Vec<u8>)> {
    vec![
        (
            "[Content_Types].xml".to_string(),
            0,
            PPTX_CONTENT_TYPES.to_vec(),
        ),
        ("_rels/.rels".to_string(), 0, PPTX_ROOT_RELS.to_vec()),
        (
            "ppt/presentation.xml".to_string(),
            0,
            presentation.as_bytes().to_vec(),
        ),
    ]
}

type SlideRels<'a> = (&'a str, &'a [(&'a str, &'a str, &'a str)]);

fn pptx_package(
    presentation: &str,
    presentation_rels: &[(&str, &str, &str)],
    slides: &[(&str, &str)],
    slide_rels: &[SlideRels<'_>],
    media: &[(&str, u16, &[u8])],
) -> Vec<u8> {
    let mut entries = standard_pptx_entries(presentation);
    entries.push((
        "ppt/_rels/presentation.xml.rels".to_string(),
        0,
        rels_xml(presentation_rels).into_bytes(),
    ));
    for (name, xml) in slides {
        entries.push(((*name).to_string(), 0, xml.as_bytes().to_vec()));
    }
    for (name, rels) in slide_rels {
        entries.push(((*name).to_string(), 0, rels_xml(rels).into_bytes()));
    }
    for (name, method, body) in media {
        entries.push(((*name).to_string(), *method, body.to_vec()));
    }
    package_owned(&entries)
}

fn single_slide_deck(
    slide_name: Option<&str>,
    shapes: &str,
) -> (String, Vec<(String, u16, Vec<u8>)>) {
    let presentation = presentation_xml(&["rIdSlide1"]);
    let slide = slide_xml(slide_name, shapes);
    (
        presentation,
        vec![("ppt/slides/slide1.xml".to_string(), 0, slide.into_bytes())],
    )
}

#[test]
fn pptx_follows_slide_id_list_order_and_extracts_provenance() {
    let img_a = png(10, 20);
    let img_b = png(30, 40);
    let img_vml = png(80, 90);
    let img_layout = png(50, 50);
    let img_master = png(60, 60);
    let img_notes = png(70, 70);
    let presentation = presentation_xml(&["rIdSlide2", "rIdSlide1"]);
    let slide2_shapes = format!(
        "{}{}{}",
        picture_xml("rIdPicA", " descr=\"Slide two alt\""),
        "<v:shape><v:imagedata r:id=\"rIdVml\"/></v:shape>",
        title_shape("ctrTitle", "Declared Title")
    );
    let slide2 = slide_xml(Some("Named Deck"), &slide2_shapes);
    let slide1_shapes = format!(
        "{}{}",
        picture_xml("rIdPicB", " descr=\"Slide one alt\""),
        picture_xml("rIdLogo", "")
    );
    let slide1 = slide_xml(Some(""), &slide1_shapes);
    let layout = slide_xml(
        Some("Layout"),
        &format!(
            "{}{}",
            title_shape("title", "Layout title"),
            picture_xml("rIdLayoutPic", " descr=\"Layout pic\"")
        ),
    );
    let master = slide_xml(
        Some("Master"),
        &format!(
            "{}{}",
            title_shape("title", "Master title"),
            picture_xml("rIdMasterPic", "")
        ),
    );
    let notes = slide_xml(
        Some("Notes"),
        &picture_xml("rIdNotesPic", " descr=\"Notes pic\""),
    );
    let mut entries = standard_pptx_entries(&presentation);
    entries.push((
        "ppt/_rels/presentation.xml.rels".into(),
        0,
        rels_xml(&[
            ("rIdSlide1", PPTX_SLIDE_REL, "slides/slide1.xml"),
            ("rIdSlide2", PPTX_SLIDE_REL, "slides/slide2.xml"),
            (
                "rIdMaster",
                PPTX_MASTER_REL,
                "slideMasters/slideMaster1.xml",
            ),
        ])
        .into_bytes(),
    ));
    entries.push(("ppt/slides/slide1.xml".into(), 0, slide1.into_bytes()));
    entries.push(("ppt/slides/slide2.xml".into(), 0, slide2.into_bytes()));
    entries.push((
        "ppt/slides/_rels/slide1.xml.rels".into(),
        0,
        rels_xml(&[
            ("rIdPicB", PPTX_IMAGE_REL, "../media/image-b.png"),
            ("rIdLogo", PPTX_IMAGE_REL, "../media/image-a.png"),
            (
                "rIdLayout",
                PPTX_LAYOUT_REL,
                "../slideLayouts/slideLayout1.xml",
            ),
            ("rIdNotes", PPTX_NOTES_REL, "../notesSlides/notesSlide1.xml"),
        ])
        .into_bytes(),
    ));
    entries.push((
        "ppt/slides/_rels/slide2.xml.rels".into(),
        0,
        rels_xml(&[
            ("rIdPicA", PPTX_IMAGE_REL, "../media/image-a.png"),
            ("rIdVml", PPTX_IMAGE_REL, "../media/image-vml.png"),
            (
                "rIdLayout",
                PPTX_LAYOUT_REL,
                "../slideLayouts/slideLayout1.xml",
            ),
        ])
        .into_bytes(),
    ));
    entries.push((
        "ppt/slideLayouts/slideLayout1.xml".into(),
        0,
        layout.into_bytes(),
    ));
    entries.push((
        "ppt/slideLayouts/_rels/slideLayout1.xml.rels".into(),
        0,
        rels_xml(&[("rIdLayoutPic", PPTX_IMAGE_REL, "../media/layout.png")]).into_bytes(),
    ));
    entries.push((
        "ppt/slideMasters/slideMaster1.xml".into(),
        0,
        master.into_bytes(),
    ));
    entries.push((
        "ppt/slideMasters/_rels/slideMaster1.xml.rels".into(),
        0,
        rels_xml(&[("rIdMasterPic", PPTX_IMAGE_REL, "../media/master.png")]).into_bytes(),
    ));
    entries.push((
        "ppt/notesSlides/notesSlide1.xml".into(),
        0,
        notes.into_bytes(),
    ));
    entries.push((
        "ppt/notesSlides/_rels/notesSlide1.xml.rels".into(),
        0,
        rels_xml(&[("rIdNotesPic", PPTX_IMAGE_REL, "../media/notes.png")]).into_bytes(),
    ));
    entries.push(("ppt/media/image-a.png".into(), 8, img_a.clone()));
    entries.push(("ppt/media/image-b.png".into(), 0, img_b.clone()));
    entries.push(("ppt/media/image-vml.png".into(), 0, img_vml.clone()));
    entries.push(("ppt/media/layout.png".into(), 0, img_layout));
    entries.push(("ppt/media/master.png".into(), 0, img_master));
    entries.push(("ppt/media/notes.png".into(), 0, img_notes));
    entries.push(("ppt/media/orphan.png".into(), 0, png(99, 99)));
    entries.push(("docProps/thumbnail.png".into(), 0, png(98, 98)));
    let deck = package_owned(&entries);
    let options = DocumentImagesOptions::default();
    let result = document_images(&deck, Some("deck.pptx"), None, &options).unwrap();
    assert_eq!(result.format, "pptx");
    assert_eq!(result.images.len(), 4);
    assert!(!result.entries_truncated);
    assert!(!result.bytes_truncated);
    assert!(
        result.unreadable_parts.is_empty(),
        "{:?}",
        result.unreadable_parts
    );
    let locations: Vec<Option<&str>> = result
        .images
        .iter()
        .map(|image| image.location.as_deref())
        .collect();
    assert_eq!(
        locations,
        vec![
            Some("ppt/slides/slide2.xml#rIdPicA"),
            Some("ppt/slides/slide2.xml#rIdVml"),
            Some("ppt/slides/slide1.xml#rIdPicB"),
            Some("ppt/slides/slide1.xml#rIdLogo"),
        ]
    );
    let sections: Vec<usize> = result.images.iter().map(|image| image.section).collect();
    assert_eq!(sections, vec![0, 0, 1, 1]);
    let labels: Vec<Option<&str>> = result
        .images
        .iter()
        .map(|image| image.section_label.as_deref())
        .collect();
    assert_eq!(
        labels,
        vec![Some("Named Deck"), Some("Named Deck"), None, None]
    );
    let headings: Vec<Option<&str>> = result
        .images
        .iter()
        .map(|image| image.heading.as_deref())
        .collect();
    assert_eq!(
        headings,
        vec![Some("Declared Title"), Some("Declared Title"), None, None]
    );
    let alts: Vec<Option<&str>> = result
        .images
        .iter()
        .map(|image| image.alt_text.as_deref())
        .collect();
    assert_eq!(
        alts,
        vec![Some("Slide two alt"), None, Some("Slide one alt"), None]
    );
    let paths: Vec<Option<&str>> = result
        .images
        .iter()
        .map(|image| image.source_path.as_deref())
        .collect();
    assert_eq!(
        paths,
        vec![
            Some("ppt/media/image-a.png"),
            Some("ppt/media/image-vml.png"),
            Some("ppt/media/image-b.png"),
            Some("ppt/media/image-a.png"),
        ]
    );
    for image in &result.images {
        assert_eq!(image.caption, None);
        assert_eq!(image.media_type, "image/png");
        assert_eq!(image.format, Some("png"));
    }
    assert!(Arc::ptr_eq(
        result.images[0].data.as_ref().unwrap(),
        result.images[3].data.as_ref().unwrap()
    ));
    assert_eq!(result.images[0].sha256, result.images[3].sha256);
    assert_eq!(
        (result.images[0].width_px, result.images[0].height_px),
        (Some(10), Some(20))
    );
    assert_eq!(
        (result.images[2].width_px, result.images[2].height_px),
        (Some(30), Some(40))
    );
    assert!(
        result
            .images
            .iter()
            .all(|image| image
                .source_path
                .as_deref()
                .is_none_or(|path| !path.contains("layout")
                    && !path.contains("master")
                    && !path.contains("notes")
                    && !path.contains("orphan")
                    && !path.contains("thumbnail")))
    );

    let mut reader = std::io::Cursor::new(&deck);
    let reader_result = document_images_reader(
        &mut reader,
        deck.len() as u64,
        Some("deck.pptx"),
        None,
        &options,
    )
    .unwrap();
    assert_eq!(reader_result, result);

    let meta = document_images(
        &deck,
        Some("deck.pptx"),
        None,
        &DocumentImagesOptions::default().with_include_bytes(false),
    )
    .unwrap();
    assert_include_bytes_parity(&result, &meta);
}

#[test]
fn pptx_deferred_slide_metadata_reaches_images_before_title_and_across_csld_elements() {
    let slide = format!(
        "<?xml version=\"1.0\"?><p:sld xmlns:p=\"{PPTX_P_NS}\" xmlns:a=\"{PPTX_A_NS}\" \
         xmlns:r=\"{PPTX_R_NS}\" xmlns:v=\"{PPTX_V_NS}\">\
         <p:cSld name=\"First\"><p:spTree>{}</p:spTree></p:cSld>\
         <p:cSld name=\"Final\"><p:spTree>{}{}</p:spTree></p:cSld>\
         </p:sld>",
        picture_xml("rIdA", " descr=\"First alt\""),
        picture_xml("rIdB", " descr=\"Second alt\""),
        title_shape("title", "Late Title"),
    );
    let img = png(2, 2);
    let deck = pptx_package(
        &presentation_xml(&["rIdSlide1"]),
        &[("rIdSlide1", PPTX_SLIDE_REL, "slides/slide1.xml")],
        &[("ppt/slides/slide1.xml", &slide)],
        &[(
            "ppt/slides/_rels/slide1.xml.rels",
            &[
                ("rIdA", PPTX_IMAGE_REL, "../media/a.png"),
                ("rIdB", PPTX_IMAGE_REL, "../media/b.png"),
            ],
        )],
        &[("ppt/media/a.png", 0, &img), ("ppt/media/b.png", 0, &img)],
    );
    let result = document_images(
        &deck,
        Some("deferred.pptx"),
        None,
        &DocumentImagesOptions::default(),
    )
    .unwrap();
    let locations: Vec<Option<&str>> = result
        .images
        .iter()
        .map(|image| image.location.as_deref())
        .collect();
    assert_eq!(
        locations,
        vec![
            Some("ppt/slides/slide1.xml#rIdA"),
            Some("ppt/slides/slide1.xml#rIdB"),
        ]
    );
    for image in &result.images {
        assert_eq!(image.section_label.as_deref(), Some("Final"));
        assert_eq!(image.heading.as_deref(), Some("Late Title"));
    }
}

#[test]
fn pptx_walks_grouped_pictures_in_preorder() {
    let pic_a = png(1, 1);
    let pic_b = png(2, 2);
    let pic_c = png(3, 3);
    let pic_d = png(4, 4);
    let pic_e = png(5, 5);
    let grouped = group_xml(&format!(
        "{}{}{}",
        picture_xml("rIdB", " descr=\"Group one\""),
        group_xml(&picture_xml("rIdC", " descr=\"Nested two\"")),
        picture_xml("rIdD", " descr=\"Group three\"")
    ));
    let shapes = format!(
        "{}{}{}{}{}",
        title_shape("title", "Deck Title"),
        picture_xml("rIdA", " descr=\"Top\""),
        grouped,
        picture_xml("rIdE", " descr=\"After group\""),
        ""
    );
    let (presentation, slides) = single_slide_deck(Some("Groups"), &shapes);
    let mut entries = standard_pptx_entries(&presentation);
    entries.push((
        "ppt/_rels/presentation.xml.rels".into(),
        0,
        rels_xml(&[("rIdSlide1", PPTX_SLIDE_REL, "slides/slide1.xml")]).into_bytes(),
    ));
    entries.extend(slides);
    entries.push((
        "ppt/slides/_rels/slide1.xml.rels".into(),
        0,
        rels_xml(&[
            ("rIdA", PPTX_IMAGE_REL, "../media/a.png"),
            ("rIdB", PPTX_IMAGE_REL, "../media/b.png"),
            ("rIdC", PPTX_IMAGE_REL, "../media/c.png"),
            ("rIdD", PPTX_IMAGE_REL, "../media/d.png"),
            ("rIdE", PPTX_IMAGE_REL, "../media/e.png"),
        ])
        .into_bytes(),
    ));
    for (name, body) in [
        ("ppt/media/a.png", &pic_a),
        ("ppt/media/b.png", &pic_b),
        ("ppt/media/c.png", &pic_c),
        ("ppt/media/d.png", &pic_d),
        ("ppt/media/e.png", &pic_e),
    ] {
        entries.push((name.into(), 0, body.clone()));
    }
    let deck = package_owned(&entries);
    let result = document_images(
        &deck,
        Some("groups.pptx"),
        None,
        &DocumentImagesOptions::default(),
    )
    .unwrap();
    let locations: Vec<Option<&str>> = result
        .images
        .iter()
        .map(|image| image.location.as_deref())
        .collect();
    assert_eq!(
        locations,
        vec![
            Some("ppt/slides/slide1.xml#rIdA"),
            Some("ppt/slides/slide1.xml#rIdB"),
            Some("ppt/slides/slide1.xml#rIdC"),
            Some("ppt/slides/slide1.xml#rIdD"),
            Some("ppt/slides/slide1.xml#rIdE"),
        ]
    );
    let alts: Vec<Option<&str>> = result
        .images
        .iter()
        .map(|image| image.alt_text.as_deref())
        .collect();
    assert_eq!(
        alts,
        vec![
            Some("Top"),
            Some("Group one"),
            Some("Nested two"),
            Some("Group three"),
            Some("After group"),
        ]
    );
    assert!(result.images.iter().all(|image| image.section == 0
        && image.section_label.as_deref() == Some("Groups")
        && image.heading.as_deref() == Some("Deck Title")));
}

#[test]
fn pptx_ignores_unreferenced_large_video_and_skips_video_relationships() {
    let img = png(2, 2);
    let presentation = presentation_xml(&["rIdSlide1"]);
    let slide = slide_xml(
        Some("Deck"),
        &format!(
            "{}{}",
            picture_xml("rIdPic", " descr=\"Usable\""),
            picture_xml("rIdVideo", "")
        ),
    );
    let mut entries = standard_pptx_entries(&presentation);
    entries.push((
        "ppt/_rels/presentation.xml.rels".into(),
        0,
        rels_xml(&[("rIdSlide1", PPTX_SLIDE_REL, "slides/slide1.xml")]).into_bytes(),
    ));
    entries.push(("ppt/slides/slide1.xml".into(), 0, slide.into_bytes()));
    entries.push((
        "ppt/slides/_rels/slide1.xml.rels".into(),
        0,
        rels_xml(&[
            ("rIdPic", PPTX_IMAGE_REL, "../media/ok.png"),
            ("rIdVideo", PPTX_VIDEO_REL, "../media/clip.mp4"),
        ])
        .into_bytes(),
    ));
    entries.push(("ppt/media/ok.png".into(), 0, img));
    let entry_bodies: Vec<Entry<'_>> = entries
        .iter()
        .map(|(name, method, body)| Entry::honest(name, body.as_slice(), *method))
        .collect();
    let mut all_entries = entry_bodies;
    all_entries.push(Entry {
        declare: Some(150 * 1024 * 1024),
        local_name: Some("ppt/media/other-huge.mp4"),
        ..Entry::honest("ppt/media/huge.mp4", b"tiny", 8)
    });
    all_entries.push(Entry {
        method: 99,
        declare: Some(150 * 1024 * 1024),
        ..Entry::honest("ppt/media/clip.mp4", b"corrupt video member", 0)
    });
    let deck = assemble(&all_entries);
    for (label, result) in [
        (
            "bytes",
            document_images(
                &deck,
                Some("video.pptx"),
                None,
                &DocumentImagesOptions::default(),
            ),
        ),
        (
            "reader",
            document_images_reader(
                &mut std::io::Cursor::new(&deck),
                deck.len() as u64,
                Some("video.pptx"),
                None,
                &DocumentImagesOptions::default(),
            ),
        ),
    ] {
        let result = result.unwrap_or_else(|err| panic!("{label}: {err}"));
        assert_eq!(result.format, "pptx");
        assert_eq!(result.images.len(), 1, "{label}");
        assert_eq!(
            result.images[0].location.as_deref(),
            Some("ppt/slides/slide1.xml#rIdPic")
        );
        assert_eq!(result.images[0].alt_text.as_deref(), Some("Usable"));
    }
}

#[test]
fn pptx_accepts_all_presentation_family_spellings() {
    let img = png(2, 2);
    let presentation = presentation_xml(&["rIdSlide1"]);
    let slide = slide_xml(Some("Deck"), &picture_xml("rIdPic", ""));
    let deck = pptx_package(
        &presentation,
        &[("rIdSlide1", PPTX_SLIDE_REL, "slides/slide1.xml")],
        &[("ppt/slides/slide1.xml", &slide)],
        &[(
            "ppt/slides/_rels/slide1.xml.rels",
            &[("rIdPic", PPTX_IMAGE_REL, "../media/ok.png")],
        )],
        &[("ppt/media/ok.png", 0, &img)],
    );
    let options = DocumentImagesOptions::default();
    for spelling in ["pptx", "pptm", "ppsx", "ppsm", "potx", "potm"] {
        let result = document_images(&deck, None, Some(spelling), &options)
            .unwrap_or_else(|err| panic!("format={spelling}: {err}"));
        assert_eq!(result.format, "pptx");
        assert_eq!(result.images.len(), 1);
        let hinted = document_images(&deck, Some(&format!("deck.{spelling}")), None, &options)
            .unwrap_or_else(|err| panic!("name_hint={spelling}: {err}"));
        assert_eq!(hinted, result);
    }
}

#[test]
fn pptx_alternate_content_emits_one_rendering_per_picture() {
    let alternate = |choice: &str, fallback: &str| {
        format!(
            "<mc:AlternateContent \
             xmlns:mc=\"http://schemas.openxmlformats.org/markup-compatibility/2006\">\
             <mc:Choice Requires=\"a\">{choice}</mc:Choice>\
             <mc:Fallback>{fallback}</mc:Fallback></mc:AlternateContent>"
        )
    };
    let slide = slide_xml(
        Some("Alternates"),
        &format!(
            "{}{}",
            alternate(
                &picture_xml("rIdModern", ""),
                &picture_xml("rIdModernFallback", "")
            ),
            alternate(
                "<future:rendering xmlns:future=\"urn:future\"/>",
                &picture_xml("rIdLegacy", "")
            )
        ),
    );
    let image = png(2, 2);
    let deck = pptx_package(
        &presentation_xml(&["rIdSlide1"]),
        &[("rIdSlide1", PPTX_SLIDE_REL, "slides/slide1.xml")],
        &[("ppt/slides/slide1.xml", &slide)],
        &[(
            "ppt/slides/_rels/slide1.xml.rels",
            &[
                ("rIdModern", PPTX_IMAGE_REL, "../media/shared.png"),
                ("rIdModernFallback", PPTX_IMAGE_REL, "../media/shared.png"),
                ("rIdLegacy", PPTX_IMAGE_REL, "../media/shared.png"),
            ],
        )],
        &[("ppt/media/shared.png", 0, &image)],
    );
    let options = DocumentImagesOptions::default();

    for (label, result) in [
        (
            "bytes",
            document_images(&deck, Some("alternate.pptx"), None, &options),
        ),
        (
            "reader",
            document_images_reader(
                &mut std::io::Cursor::new(&deck),
                deck.len() as u64,
                Some("alternate.pptx"),
                None,
                &options,
            ),
        ),
    ] {
        let result = result.unwrap_or_else(|err| panic!("{label}: {err}"));
        assert_eq!(
            result
                .images
                .iter()
                .map(|image| image.location.as_deref())
                .collect::<Vec<_>>(),
            vec![
                Some("ppt/slides/slide1.xml#rIdModern"),
                Some("ppt/slides/slide1.xml#rIdLegacy")
            ],
            "{label}: each AlternateContent block is one visual placement"
        );
    }
}

#[test]
fn pptx_title_preserves_run_whitespace() {
    let title = title_shape(
        "title",
        "Quarterly&#9;</a:t></a:r><a:r><a:t>Report</a:t></a:r><a:br/><a:r><a:t>2026",
    );
    let slide = slide_xml(
        Some("Whitespace"),
        &format!("{title}{}", picture_xml("rIdPic", "")),
    );
    let img = png(2, 2);
    let deck = pptx_package(
        &presentation_xml(&["rIdSlide1"]),
        &[("rIdSlide1", PPTX_SLIDE_REL, "slides/slide1.xml")],
        &[("ppt/slides/slide1.xml", &slide)],
        &[(
            "ppt/slides/_rels/slide1.xml.rels",
            &[("rIdPic", PPTX_IMAGE_REL, "../media/pic.png")],
        )],
        &[("ppt/media/pic.png", 0, &img)],
    );
    let options = DocumentImagesOptions::default();
    for (label, result) in [
        (
            "bytes",
            document_images(&deck, Some("whitespace.pptx"), None, &options),
        ),
        (
            "reader",
            document_images_reader(
                &mut std::io::Cursor::new(&deck),
                deck.len() as u64,
                Some("whitespace.pptx"),
                None,
                &options,
            ),
        ),
    ] {
        let result = result.unwrap_or_else(|err| panic!("{label}: {err}"));
        assert_eq!(result.images.len(), 1, "{label}");
        assert_eq!(
            result.images[0].heading.as_deref(),
            Some("Quarterly Report 2026"),
            "{label}"
        );
    }
}

#[test]
fn pptx_empty_deck_returns_no_images() {
    let deck = pptx_package(&presentation_xml(&[]), &[], &[], &[], &[]);
    let options = DocumentImagesOptions::default();
    for (label, result) in [
        (
            "bytes",
            document_images(&deck, Some("empty.pptx"), None, &options),
        ),
        (
            "reader",
            document_images_reader(
                &mut std::io::Cursor::new(&deck),
                deck.len() as u64,
                Some("empty.pptx"),
                None,
                &options,
            ),
        ),
    ] {
        let result = result.unwrap_or_else(|err| panic!("{label}: {err}"));
        assert_eq!(result.format, "pptx");
        assert!(result.images.is_empty(), "{label}");
        assert!(!result.entries_truncated, "{label}");
        assert!(!result.bytes_truncated, "{label}");
        assert!(!result.text_truncated, "{label}");
        assert_eq!(result.skipped_oversized, 0, "{label}");
        assert!(result.unreadable_parts.is_empty(), "{label}");
    }
}

#[test]
fn pptx_reads_strict_namespaces_and_relationship_types() {
    const STRICT_P: &str = "http://purl.oclc.org/ooxml/presentationml/main";
    const STRICT_A: &str = "http://purl.oclc.org/ooxml/drawingml/main";
    const STRICT_R: &str = "http://purl.oclc.org/ooxml/officeDocument/relationships";
    let strict = |xml: &str| {
        xml.replace(PPTX_P_NS, STRICT_P)
            .replace(PPTX_A_NS, STRICT_A)
            .replace(PPTX_R_NS, STRICT_R)
    };
    let presentation = strict(&presentation_xml(&["rIdSlide1"]));
    let slide = strict(&slide_xml(
        Some("Strict deck"),
        &format!(
            "{}{}",
            title_shape("title", "Strict title"),
            picture_xml("rIdPic", " descr=\"Strict alt\"")
        ),
    ));
    let img = png(7, 8);
    let mut entries = standard_pptx_entries(&presentation);
    entries.retain(|(name, _, _)| name != "_rels/.rels");
    entries.push((
        "_rels/.rels".into(),
        0,
        strict(std::str::from_utf8(PPTX_ROOT_RELS).unwrap()).into_bytes(),
    ));
    entries.push((
        "ppt/_rels/presentation.xml.rels".into(),
        0,
        rels_xml(&[(
            "rIdSlide1",
            &format!("{STRICT_R}/slide"),
            "slides/slide1.xml",
        )])
        .into_bytes(),
    ));
    entries.push(("ppt/slides/slide1.xml".into(), 0, slide.into_bytes()));
    entries.push((
        "ppt/slides/_rels/slide1.xml.rels".into(),
        0,
        rels_xml(&[(
            "rIdPic",
            &format!("{STRICT_R}/image"),
            "../media/strict.png",
        )])
        .into_bytes(),
    ));
    entries.push(("ppt/media/strict.png".into(), 0, img));
    let deck = package_owned(&entries);
    let result = document_images(
        &deck,
        Some("strict.pptx"),
        None,
        &DocumentImagesOptions::default(),
    )
    .unwrap();
    assert_eq!(result.images.len(), 1);
    let image = &result.images[0];
    assert_eq!(image.section_label.as_deref(), Some("Strict deck"));
    assert_eq!(image.heading.as_deref(), Some("Strict title"));
    assert_eq!(image.alt_text.as_deref(), Some("Strict alt"));
    assert_eq!(image.source_path.as_deref(), Some("ppt/media/strict.png"));
}

#[test]
fn pptx_placement_cap_stops_before_later_slide_parts() {
    let presentation = presentation_xml(&["rIdSlide1", "rIdSlide2"]);
    let first_slide = slide_xml(
        Some("First"),
        &format!("{}{}", picture_xml("rIdA", ""), picture_xml("rIdB", "")),
    );
    let img = png(2, 2);
    let deck = pptx_package(
        &presentation,
        &[
            ("rIdSlide1", PPTX_SLIDE_REL, "slides/slide1.xml"),
            ("rIdSlide2", PPTX_SLIDE_REL, "slides/slide2.xml"),
        ],
        &[
            ("ppt/slides/slide1.xml", &first_slide),
            ("ppt/slides/slide2.xml", "<notSld/>"),
        ],
        &[(
            "ppt/slides/_rels/slide1.xml.rels",
            &[
                ("rIdA", PPTX_IMAGE_REL, "../media/a.png"),
                ("rIdB", PPTX_IMAGE_REL, "../media/b.png"),
            ],
        )],
        &[("ppt/media/a.png", 0, &img), ("ppt/media/b.png", 0, &img)],
    );
    let options = DocumentImagesOptions::default().with_max_images(1);
    for (label, result) in [
        (
            "bytes",
            document_images(&deck, Some("cap.pptx"), None, &options),
        ),
        (
            "reader",
            document_images_reader(
                &mut std::io::Cursor::new(&deck),
                deck.len() as u64,
                Some("cap.pptx"),
                None,
                &options,
            ),
        ),
    ] {
        let result = result.unwrap_or_else(|err| panic!("{label}: {err}"));
        assert_eq!(result.images.len(), 1, "{label}");
        assert_eq!(
            result.images[0].location.as_deref(),
            Some("ppt/slides/slide1.xml#rIdA"),
            "{label}"
        );
        assert!(result.entries_truncated, "{label}");
        assert!(!result.bytes_truncated, "{label}");
    }
}

#[test]
fn pptx_caps_slide_metadata_and_marks_text_truncated() {
    let name = "n".repeat(DEFAULT_STRUCTURE_FIELD_CHARS + 1);
    let title = "t".repeat(DEFAULT_STRUCTURE_FIELD_CHARS + 1);
    let alt = "a".repeat(DEFAULT_STRUCTURE_FIELD_CHARS + 1);
    let slide = slide_xml(
        Some(&name),
        &format!(
            "{}{}",
            title_shape("title", &title),
            picture_xml("rIdPic", &format!(" descr=\"{alt}\""))
        ),
    );
    let img = png(2, 2);
    let deck = pptx_package(
        &presentation_xml(&["rIdSlide1"]),
        &[("rIdSlide1", PPTX_SLIDE_REL, "slides/slide1.xml")],
        &[("ppt/slides/slide1.xml", &slide)],
        &[(
            "ppt/slides/_rels/slide1.xml.rels",
            &[("rIdPic", PPTX_IMAGE_REL, "../media/pic.png")],
        )],
        &[("ppt/media/pic.png", 0, &img)],
    );
    let result = document_images(
        &deck,
        Some("metadata.pptx"),
        None,
        &DocumentImagesOptions::default(),
    )
    .unwrap();
    assert!(result.text_truncated);
    let image = &result.images[0];
    assert_eq!(
        image.section_label.as_deref(),
        Some(name[..name.len() - 1].as_ref())
    );
    assert_eq!(
        image.heading.as_deref(),
        Some(title[..title.len() - 1].as_ref())
    );
    assert_eq!(
        image.alt_text.as_deref(),
        Some(alt[..alt.len() - 1].as_ref())
    );
}

#[test]
fn pptx_deferred_metadata_carries_text_cut_for_images_before_capped_metadata() {
    let long_name = "n".repeat(DEFAULT_STRUCTURE_FIELD_CHARS + 1);
    let long_title = "t".repeat(DEFAULT_STRUCTURE_FIELD_CHARS + 1);
    let cases = [
        (
            "name cut",
            long_name.as_str(),
            "Short title",
            long_name[..long_name.len() - 1].to_string(),
            "Short title".to_string(),
        ),
        (
            "title cut",
            "Short name",
            long_title.as_str(),
            "Short name".to_string(),
            long_title[..long_title.len() - 1].to_string(),
        ),
    ];
    let img = png(2, 2);
    for (label, name, title, expected_label, expected_heading) in cases {
        let slide = slide_xml(
            Some(name),
            &format!(
                "{}{}",
                picture_xml("rIdPic", ""),
                title_shape("title", title)
            ),
        );
        let deck = pptx_package(
            &presentation_xml(&["rIdSlide1"]),
            &[("rIdSlide1", PPTX_SLIDE_REL, "slides/slide1.xml")],
            &[("ppt/slides/slide1.xml", &slide)],
            &[(
                "ppt/slides/_rels/slide1.xml.rels",
                &[("rIdPic", PPTX_IMAGE_REL, "../media/pic.png")],
            )],
            &[("ppt/media/pic.png", 0, &img)],
        );
        let result = document_images(
            &deck,
            Some("capped-deferred.pptx"),
            None,
            &DocumentImagesOptions::default(),
        )
        .unwrap_or_else(|err| panic!("{label}: {err}"));
        assert!(result.text_truncated, "{label}");
        let image = &result.images[0];
        assert_eq!(
            image.section_label.as_deref(),
            Some(expected_label.as_str()),
            "{label}"
        );
        assert_eq!(
            image.heading.as_deref(),
            Some(expected_heading.as_str()),
            "{label}"
        );
    }
}

#[test]
fn pptx_early_stop_preserves_slide_metadata_resolved_after_the_stopped_image() {
    let slide = slide_xml(
        Some("Stopped deck"),
        &format!(
            "{}{}{}",
            picture_xml("rIdFirst", ""),
            picture_xml("rIdSecond", ""),
            title_shape("ctrTitle", "Late Title")
        ),
    );
    let img = png(2, 2);
    let deck = pptx_package(
        &presentation_xml(&["rIdSlide1"]),
        &[("rIdSlide1", PPTX_SLIDE_REL, "slides/slide1.xml")],
        &[("ppt/slides/slide1.xml", &slide)],
        &[(
            "ppt/slides/_rels/slide1.xml.rels",
            &[
                ("rIdFirst", PPTX_IMAGE_REL, "../media/pic.png"),
                ("rIdSecond", PPTX_IMAGE_REL, "../media/pic.png"),
            ],
        )],
        &[("ppt/media/pic.png", 0, &img)],
    );
    let options = DocumentImagesOptions::default().with_max_images(1);
    for (label, result) in [
        (
            "bytes",
            document_images(&deck, Some("stopped.pptx"), None, &options),
        ),
        (
            "reader",
            document_images_reader(
                &mut std::io::Cursor::new(&deck),
                deck.len() as u64,
                Some("stopped.pptx"),
                None,
                &options,
            ),
        ),
    ] {
        let result = result.unwrap_or_else(|err| panic!("{label}: {err}"));
        assert_eq!(result.images.len(), 1, "{label}");
        let image = &result.images[0];
        assert_eq!(
            image.location.as_deref(),
            Some("ppt/slides/slide1.xml#rIdFirst"),
            "{label}"
        );
        assert_eq!(
            image.section_label.as_deref(),
            Some("Stopped deck"),
            "{label}"
        );
        assert_eq!(image.heading.as_deref(), Some("Late Title"), "{label}");
        assert!(result.entries_truncated, "{label}");
        assert!(!result.bytes_truncated, "{label}");
        assert!(!result.text_truncated, "{label}");
    }
}

#[test]
fn pptx_early_stop_still_refuses_unresolved_entities_later_in_the_slide() {
    let slide = slide_xml(
        Some("Broken"),
        &format!(
            "{}{}{}",
            picture_xml("rIdFirst", ""),
            picture_xml("rIdSecond", ""),
            "<p:sp><p:nvSpPr><p:cNvPr id=\"2\" name=\"Late\"/><p:cNvSpPr/>\
             <p:nvPr/></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/>\
             <a:p><a:r><a:t>&bogus;</a:t></a:r></a:p></p:txBody></p:sp>",
        ),
    );
    let img = png(2, 2);
    let deck = pptx_package(
        &presentation_xml(&["rIdSlide1"]),
        &[("rIdSlide1", PPTX_SLIDE_REL, "slides/slide1.xml")],
        &[("ppt/slides/slide1.xml", &slide)],
        &[(
            "ppt/slides/_rels/slide1.xml.rels",
            &[
                ("rIdFirst", PPTX_IMAGE_REL, "../media/pic.png"),
                ("rIdSecond", PPTX_IMAGE_REL, "../media/pic.png"),
            ],
        )],
        &[("ppt/media/pic.png", 0, &img)],
    );
    let options = DocumentImagesOptions::default().with_max_images(1);
    for (label, result) in [
        (
            "bytes",
            document_images(&deck, Some("broken.pptx"), None, &options),
        ),
        (
            "reader",
            document_images_reader(
                &mut std::io::Cursor::new(&deck),
                deck.len() as u64,
                Some("broken.pptx"),
                None,
                &options,
            ),
        ),
    ] {
        let err = result.expect_err(&format!(
            "{label}: malformed trailing slide XML must refuse despite the placement cap"
        ));
        assert!(matches!(err, DocumentError::Convert(_)), "{label}: {err}");
        assert!(err.to_string().contains("entity"), "{label}: {err}");
    }
}

#[test]
fn pptx_malformed_xml_refusal_wins_over_earlier_placement_attribute_error() {
    let slide = slide_xml(
        Some("Broken"),
        &format!(
            "{}{}",
            picture_xml("rIdPic", " descr=\"one\" DESCR=\"two\""),
            "<p:sp><p:nvSpPr><p:cNvPr id=\"2\" name=\"Body\"/><p:cNvSpPr/>\
             <p:nvPr/></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/>\
             <a:p><a:r><a:t>&bogus;</a:t></a:r></a:p></p:txBody></p:sp>",
        ),
    );
    let img = png(2, 2);
    let deck = pptx_package(
        &presentation_xml(&["rIdSlide1"]),
        &[("rIdSlide1", PPTX_SLIDE_REL, "slides/slide1.xml")],
        &[("ppt/slides/slide1.xml", &slide)],
        &[(
            "ppt/slides/_rels/slide1.xml.rels",
            &[("rIdPic", PPTX_IMAGE_REL, "../media/pic.png")],
        )],
        &[("ppt/media/pic.png", 0, &img)],
    );
    for (label, result) in [
        (
            "bytes",
            document_images(
                &deck,
                Some("precedence.pptx"),
                None,
                &DocumentImagesOptions::default(),
            ),
        ),
        (
            "reader",
            document_images_reader(
                &mut std::io::Cursor::new(&deck),
                deck.len() as u64,
                Some("precedence.pptx"),
                None,
                &DocumentImagesOptions::default(),
            ),
        ),
    ] {
        let err = result.expect_err(&format!("{label}: the slide must refuse"));
        assert!(matches!(err, DocumentError::Convert(_)), "{label}: {err}");
        assert!(err.to_string().contains("entity"), "{label}: {err}");
    }
}

#[test]
fn pptx_requires_presentation_and_slide_roots_and_resolvable_slides() {
    let options = DocumentImagesOptions::default();
    let mut bad_presentation = standard_pptx_entries("<notPresentation/>");
    bad_presentation.push((
        "ppt/_rels/presentation.xml.rels".into(),
        0,
        rels_xml(&[]).into_bytes(),
    ));
    let bad_deck = package_owned(&bad_presentation);
    let err = document_images(&bad_deck, Some("bad.pptx"), None, &options).unwrap_err();
    assert!(matches!(err, DocumentError::Convert(_)));
    assert!(err.to_string().contains("presentation root"), "{err}");

    let mc_root_presentation = format!(
        r#"<?xml version="1.0"?><mc:AlternateContent xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" xmlns:p="{PPTX_P_NS}" xmlns:r="{PPTX_R_NS}"><mc:Choice Requires="x"><p:sldIdLst><p:sldId id="256" r:id="rIdSlide1"/></p:sldIdLst></mc:Choice></mc:AlternateContent>"#
    );
    let mut mc_root = standard_pptx_entries(&mc_root_presentation);
    mc_root.push((
        "ppt/_rels/presentation.xml.rels".into(),
        0,
        rels_xml(&[]).into_bytes(),
    ));
    let deck = package_owned(&mc_root);
    let err = document_images(&deck, Some("mcroot.pptx"), None, &options).unwrap_err();
    assert!(matches!(err, DocumentError::Convert(_)));
    assert!(err.to_string().contains("presentation root"), "{err}");

    let presentation = presentation_xml(&["rIdMissing"]);
    let mut missing_slide = standard_pptx_entries(&presentation);
    missing_slide.push((
        "ppt/_rels/presentation.xml.rels".into(),
        0,
        rels_xml(&[]).into_bytes(),
    ));
    let deck = package_owned(&missing_slide);
    let err = document_images(&deck, Some("missing.pptx"), None, &options).unwrap_err();
    assert!(matches!(err, DocumentError::Convert(_)));
    assert!(err.to_string().contains("not declared"), "{err}");

    let mut missing_target = standard_pptx_entries(&presentation);
    missing_target.push((
        "ppt/_rels/presentation.xml.rels".into(),
        0,
        rels_xml(&[("rIdMissing", PPTX_SLIDE_REL, "slides/slide1.xml")]).into_bytes(),
    ));
    let deck = package_owned(&missing_target);
    let err = document_images(&deck, Some("missing.pptx"), None, &options).unwrap_err();
    assert!(matches!(err, DocumentError::Convert(_)));
    assert!(
        err.to_string().contains("missing from the package"),
        "{err}"
    );

    let presentation = presentation_xml(&["rIdSlide1"]);
    let bad_slide = slide_xml(Some("Deck"), "");
    let bad_slide = bad_slide.replacen("p:sld", "p:notSld", 2);
    let mut wrong_slide_root = standard_pptx_entries(&presentation);
    wrong_slide_root.push((
        "ppt/_rels/presentation.xml.rels".into(),
        0,
        rels_xml(&[("rIdSlide1", PPTX_SLIDE_REL, "slides/slide1.xml")]).into_bytes(),
    ));
    wrong_slide_root.push(("ppt/slides/slide1.xml".into(), 0, bad_slide.into_bytes()));
    let deck = package_owned(&wrong_slide_root);
    let err = document_images(&deck, Some("root.pptx"), None, &options).unwrap_err();
    assert!(matches!(err, DocumentError::Convert(_)));
    assert!(err.to_string().contains("slide root"), "{err}");

    let mc_root_slide = format!(
        r#"<?xml version="1.0"?><mc:AlternateContent xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" xmlns:p="{PPTX_P_NS}" xmlns:r="{PPTX_R_NS}"><mc:Choice Requires="x"><p:sld><p:cSld><p:spTree/></p:cSld></p:sld></mc:Choice></mc:AlternateContent>"#
    );
    let mut mc_slide_root = standard_pptx_entries(&presentation);
    mc_slide_root.push((
        "ppt/_rels/presentation.xml.rels".into(),
        0,
        rels_xml(&[("rIdSlide1", PPTX_SLIDE_REL, "slides/slide1.xml")]).into_bytes(),
    ));
    mc_slide_root.push((
        "ppt/slides/slide1.xml".into(),
        0,
        mc_root_slide.into_bytes(),
    ));
    let deck = package_owned(&mc_slide_root);
    let err = document_images(&deck, Some("mcslide.pptx"), None, &options).unwrap_err();
    assert!(matches!(err, DocumentError::Convert(_)));
    assert!(err.to_string().contains("slide root"), "{err}");
}

#[test]
fn pptx_slide_id_and_metadata_attributes_require_their_namespaces() {
    let img = png(2, 2);
    let with_image = slide_xml(Some("WithImage"), &picture_xml("rIdImg", ""));
    let plain = slide_xml(Some("Plain"), "");
    let build = |presentation: &str| {
        pptx_package(
            presentation,
            &[
                ("rIdSlide1", PPTX_SLIDE_REL, "slides/slide1.xml"),
                ("rIdSlide2", PPTX_SLIDE_REL, "slides/slide2.xml"),
            ],
            &[
                ("ppt/slides/slide1.xml", &with_image),
                ("ppt/slides/slide2.xml", &plain),
            ],
            &[(
                "ppt/slides/_rels/slide1.xml.rels",
                &[("rIdImg", PPTX_IMAGE_REL, "../media/pic.png")],
            )],
            &[("ppt/media/pic.png", 0, &img)],
        )
    };
    let locations = |deck: &[u8]| -> Result<Vec<String>, DocumentError> {
        let result = document_images(
            deck,
            Some("namespaces.pptx"),
            None,
            &DocumentImagesOptions::default(),
        )?;
        Ok(result
            .images
            .iter()
            .map(|image| image.location.clone().unwrap_or_default())
            .collect())
    };
    let presentation = |ids: &str| {
        format!(
            r#"<?xml version="1.0"?><p:presentation xmlns:p="{PPTX_P_NS}" xmlns:r="{PPTX_R_NS}"><p:sldIdLst>{ids}</p:sldIdLst></p:presentation>"#
        )
    };

    assert_eq!(
        locations(&build(&presentation(
            r#"<p:sldId id="256" r:id="rIdSlide1" xmlns:foo="urn:decoy" foo:id="rIdSlide2"/>"#
        )))
        .expect("namespaced slide id reads"),
        vec!["ppt/slides/slide1.xml#rIdImg"]
    );
    let err = locations(&build(&presentation(
        r#"<p:sldId id="256" xmlns:foo="urn:decoy" foo:id="rIdSlide1"/>"#,
    )))
    .expect_err("a non-relationships slide id must refuse");
    assert!(err.to_string().contains("relationship id"), "{err}");

    let metadata_slide = |csld_attrs: &str, ph_attrs: &str| {
        format!(
            r#"<?xml version="1.0"?><p:sld xmlns:p="{PPTX_P_NS}" xmlns:a="{PPTX_A_NS}" xmlns:r="{PPTX_R_NS}" xmlns:foo="urn:decoy"><p:cSld{csld_attrs}><p:spTree><p:sp><p:nvSpPr><p:cNvPr id="2" name="Title"/><p:cNvSpPr/><p:nvPr><p:ph {ph_attrs}/></p:nvPr></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:t>ShapeTitle</a:t></a:r></a:p></p:txBody></p:sp>{}</p:spTree></p:cSld></p:sld>"#,
            picture_xml("rIdImg", "")
        )
    };
    let metadata_locations =
        |slide_xml: &str| -> Result<(Option<String>, Option<String>), DocumentError> {
            let deck = pptx_package(
                &presentation_xml(&["rIdSlide1"]),
                &[("rIdSlide1", PPTX_SLIDE_REL, "slides/slide1.xml")],
                &[("ppt/slides/slide1.xml", slide_xml)],
                &[(
                    "ppt/slides/_rels/slide1.xml.rels",
                    &[("rIdImg", PPTX_IMAGE_REL, "../media/pic.png")],
                )],
                &[("ppt/media/pic.png", 0, &img)],
            );
            let result = document_images(
                &deck,
                Some("metadata.pptx"),
                None,
                &DocumentImagesOptions::default(),
            )?;
            let image = result.images.first().expect("slide image is admitted");
            Ok((image.section_label.clone(), image.heading.clone()))
        };

    assert_eq!(
        metadata_locations(&metadata_slide(
            r#" foo:name="Decoy""#,
            r#"foo:type="title""#
        ))
        .expect("decoy slide metadata reads"),
        (None, None),
        "wrong-namespace cSld name and ph type must not populate metadata"
    );
    assert_eq!(
        metadata_locations(&metadata_slide(r#" name="Real""#, r#"type="title""#))
            .expect("qualified slide metadata reads"),
        (Some("Real".to_string()), Some("ShapeTitle".to_string()))
    );
}

#[test]
fn pptx_alternate_content_suppresses_metadata_and_images_of_skipped_branches() {
    let body_shape = "<p:sp><p:nvSpPr><p:cNvPr id=\"3\" name=\"Body\"/><p:cNvSpPr/>\
         <p:nvPr/></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/>\
         <a:p><a:r><a:t>Body</a:t></a:r></a:p></p:txBody></p:sp>";
    let alternate = |choice: &str, fallback: &str| {
        format!(
            "<mc:AlternateContent \
             xmlns:mc=\"http://schemas.openxmlformats.org/markup-compatibility/2006\">\
             <mc:Choice Requires=\"x\">{choice}</mc:Choice>\
             <mc:Fallback>{fallback}</mc:Fallback></mc:AlternateContent>"
        )
    };
    let slide = slide_xml(
        Some("Alternates"),
        &format!(
            "{}{}",
            alternate(
                body_shape,
                &format!(
                    "{}{}",
                    title_shape("title", "Suppressed Title"),
                    picture_xml("rIdSuppressed", " descr=\"Suppressed\"")
                )
            ),
            alternate(
                "<future:rendering xmlns:future=\"urn:future\"/>",
                &format!(
                    "{}{}",
                    title_shape("ctrTitle", "Legacy Title"),
                    picture_xml("rIdLegacy", " descr=\"Legacy alt\"")
                )
            ),
        ),
    );
    let img = png(2, 2);
    let deck = pptx_package(
        &presentation_xml(&["rIdSlide1"]),
        &[("rIdSlide1", PPTX_SLIDE_REL, "slides/slide1.xml")],
        &[("ppt/slides/slide1.xml", &slide)],
        &[(
            "ppt/slides/_rels/slide1.xml.rels",
            &[
                ("rIdSuppressed", PPTX_IMAGE_REL, "../media/shared.png"),
                ("rIdLegacy", PPTX_IMAGE_REL, "../media/shared.png"),
            ],
        )],
        &[("ppt/media/shared.png", 0, &img)],
    );
    let result = document_images(
        &deck,
        Some("alternate-metadata.pptx"),
        None,
        &DocumentImagesOptions::default(),
    )
    .unwrap();
    assert_eq!(result.images.len(), 1);
    let image = &result.images[0];
    assert_eq!(
        image.location.as_deref(),
        Some("ppt/slides/slide1.xml#rIdLegacy")
    );
    assert_eq!(image.section_label.as_deref(), Some("Alternates"));
    assert_eq!(image.heading.as_deref(), Some("Legacy Title"));
    assert_eq!(image.alt_text.as_deref(), Some("Legacy alt"));
}

#[test]
fn pptx_streams_each_slide_xml_once() {
    let img = png(2, 2);
    let filler = "<p:sp><p:nvSpPr><p:cNvPr id=\"3\" name=\"Filler\"/><p:cNvSpPr/>\
         <p:nvPr/></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/>\
         <a:p><a:r><a:t>filler</a:t></a:r></a:p></p:txBody></p:sp>";
    let image_free = slide_xml(Some("Image-free"), &filler.repeat(2048));
    let with_image = slide_xml(
        Some("With image"),
        &format!(
            "{}{}",
            picture_xml("rIdPic", ""),
            title_shape("title", "Deferred title")
        ),
    );
    let deck = pptx_package(
        &presentation_xml(&["rIdSlide1", "rIdSlide2"]),
        &[
            ("rIdSlide1", PPTX_SLIDE_REL, "slides/slide1.xml"),
            ("rIdSlide2", PPTX_SLIDE_REL, "slides/slide2.xml"),
        ],
        &[
            ("ppt/slides/slide1.xml", &image_free),
            ("ppt/slides/slide2.xml", &with_image),
        ],
        &[(
            "ppt/slides/_rels/slide2.xml.rels",
            &[("rIdPic", PPTX_IMAGE_REL, "../media/pic.png")],
        )],
        &[("ppt/media/pic.png", 0, &img)],
    );
    let options = DocumentImagesOptions::default();
    let before = slide_xml_passes();
    let from_bytes = document_images(&deck, Some("passes.pptx"), None, &options).unwrap();
    assert_eq!(
        slide_xml_passes() - before,
        2,
        "each slide XML must be streamed once"
    );
    let before = slide_xml_passes();
    let from_reader = document_images_reader(
        &mut std::io::Cursor::new(&deck),
        deck.len() as u64,
        Some("passes.pptx"),
        None,
        &options,
    )
    .unwrap();
    assert_eq!(
        slide_xml_passes() - before,
        2,
        "each slide XML must be streamed once through the reader entry point"
    );
    assert_eq!(from_bytes, from_reader);
    assert_eq!(from_bytes.images.len(), 1);
    let image = &from_bytes.images[0];
    assert_eq!(
        image.location.as_deref(),
        Some("ppt/slides/slide2.xml#rIdPic")
    );
    assert_eq!(image.section_label.as_deref(), Some("With image"));
    assert_eq!(image.heading.as_deref(), Some("Deferred title"));
}

#[test]
fn pptx_slide_lists_honor_alternate_content_suppression() {
    let img = png(2, 2);
    let mc = "http://schemas.openxmlformats.org/markup-compatibility/2006";
    let list_wrapped = format!(
        r#"<?xml version="1.0"?><p:presentation xmlns:p="{PPTX_P_NS}" xmlns:r="{PPTX_R_NS}" xmlns:mc="{mc}"><mc:AlternateContent><mc:Choice Requires="x"><p:sldIdLst><p:sldId id="256" r:id="rIdSlide1"/></p:sldIdLst></mc:Choice><mc:Fallback><p:sldIdLst><p:sldId id="257" r:id="rIdSlide2"/></p:sldIdLst></mc:Fallback></mc:AlternateContent></p:presentation>"#
    );
    let entry_wrapped = format!(
        r#"<?xml version="1.0"?><p:presentation xmlns:p="{PPTX_P_NS}" xmlns:r="{PPTX_R_NS}" xmlns:mc="{mc}"><p:sldIdLst><p:sldId id="256" r:id="rIdSlide1"/><mc:AlternateContent><mc:Choice Requires="x"><p:sldId id="257" r:id="rIdSlide2"/></mc:Choice><mc:Fallback><mc:Choice/><p:sldId id="258" r:id="rIdSlide3"/></mc:Fallback></mc:AlternateContent></p:sldIdLst></p:presentation>"#
    );
    let nested_wrapped = format!(
        r#"<?xml version="1.0"?><p:presentation xmlns:p="{PPTX_P_NS}" xmlns:r="{PPTX_R_NS}" xmlns:mc="{mc}"><mc:AlternateContent><mc:Choice Requires="x"><p:sldIdLst><p:sldId id="256" r:id="rIdSlide1"/><mc:AlternateContent><mc:Choice Requires="x"><p:sldId id="257" r:id="rIdSlide2"/></mc:Choice><mc:Fallback><p:sldId id="258" r:id="rIdSlide3"/></mc:Fallback></mc:AlternateContent></p:sldIdLst></mc:Choice><mc:Fallback><p:sldIdLst><p:sldId id="258" r:id="rIdSlide3"/></p:sldIdLst></mc:Fallback></mc:AlternateContent></p:presentation>"#
    );
    let build = |presentation: &str| {
        let one = slide_xml(Some("One"), &picture_xml("rIdImg", ""));
        let two = slide_xml(Some("Two"), &picture_xml("rIdImg", ""));
        let three = slide_xml(Some("Three"), &picture_xml("rIdImg", ""));
        pptx_package(
            presentation,
            &[
                ("rIdSlide1", PPTX_SLIDE_REL, "slides/slide1.xml"),
                ("rIdSlide2", PPTX_SLIDE_REL, "slides/slide2.xml"),
                ("rIdSlide3", PPTX_SLIDE_REL, "slides/slide3.xml"),
            ],
            &[
                ("ppt/slides/slide1.xml", &one),
                ("ppt/slides/slide2.xml", &two),
                ("ppt/slides/slide3.xml", &three),
            ],
            &[
                (
                    "ppt/slides/_rels/slide1.xml.rels",
                    &[("rIdImg", PPTX_IMAGE_REL, "../media/pic.png")],
                ),
                (
                    "ppt/slides/_rels/slide2.xml.rels",
                    &[("rIdImg", PPTX_IMAGE_REL, "../media/pic.png")],
                ),
                (
                    "ppt/slides/_rels/slide3.xml.rels",
                    &[("rIdImg", PPTX_IMAGE_REL, "../media/pic.png")],
                ),
            ],
            &[("ppt/media/pic.png", 0, &img)],
        )
    };
    let locations = |deck: &[u8]| -> Vec<String> {
        document_images(
            deck,
            Some("slides.pptx"),
            None,
            &DocumentImagesOptions::default(),
        )
        .expect("alternate-content presentation reads")
        .images
        .iter()
        .map(|image| image.location.clone().unwrap_or_default())
        .collect()
    };

    assert_eq!(
        locations(&build(&list_wrapped)),
        vec!["ppt/slides/slide1.xml#rIdImg"],
        "a suppressed Fallback sldIdLst must not contribute slides"
    );
    assert_eq!(
        locations(&build(&entry_wrapped)),
        vec![
            "ppt/slides/slide1.xml#rIdImg",
            "ppt/slides/slide2.xml#rIdImg"
        ],
        "entry-level AlternateContent keeps the Choice and suppresses a Fallback even after a nested empty Choice"
    );
    assert_eq!(
        locations(&build(&nested_wrapped)),
        vec![
            "ppt/slides/slide1.xml#rIdImg",
            "ppt/slides/slide2.xml#rIdImg"
        ],
        "a nested AlternateContent wrapper keeps entries at relative depth above the list wrapper depth"
    );
}
