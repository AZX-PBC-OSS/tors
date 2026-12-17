//! The visual frames a page's runs are measured in: the box transform between
//! the raw user space the engine reports and the displayed page, and the
//! upright reading frame each run's own content rotation resolves to.
//!
//! Every span crosses the analysis seam as the engine's raw, unrotated box
//! `(x, y, L, H)` translated into visible-box space: `L` is the advance along
//! the run's writing axis, `H` the font size, and the box's bottom edge sits on
//! the glyph baseline. That box says nothing about where the ink physically
//! sits until the run's content rotation is applied, and the displayed page
//! says nothing about how the text reads until the page's declared rotation is
//! applied too. Both are quarter turns here: a run at any other angle has no
//! upright reading frame, so [`cardinal_rotation`] answers `None` for it and
//! the detector declines the page rather than guessing an axis to measure
//! columns along.

use super::{SpanInput, VERTICAL_WMODE, has_ink};

/// A run's content rotation counts as cardinal when it is within this many
/// degrees of a quarter turn. Producers round their text matrices, and a run
/// snapped to a quarter turn reports the exact float that turn implies.
pub(super) const CARDINAL_TOLERANCE_DEGREES: f32 = 0.5;

/// The quarter turn `degrees` snaps to, normalized to `{0, 90, 180, 270}`, or
/// `None` when it is not within [`CARDINAL_TOLERANCE_DEGREES`] of one.
///
/// Non-finite and out-of-range angles are refused rather than reduced: a run
/// whose angle cannot be trusted has no upright frame to read it in.
pub(super) fn cardinal_rotation(degrees: f32) -> Option<i32> {
    if !degrees.is_finite() || degrees.abs() > 360.0 {
        return None;
    }
    let snapped = (degrees / 90.0).round() as i32 * 90;
    ((degrees - snapped as f32).abs() <= CARDINAL_TOLERANCE_DEGREES)
        .then(|| snapped.rem_euclid(360))
}

/// `extent` with its sides swapped on a quarter turn: the displayed page's
/// extent for a declared rotation, and a reading frame's extent for the turn
/// that reaches it.
pub(super) fn quarter_turn_extent(extent: (f32, f32), rotation: i32) -> (f32, f32) {
    match rotation {
        90 | 270 => (extent.1, extent.0),
        _ => extent,
    }
}

/// The forward rotation transform: a frame-relative box `(x, y, w, h)` in a
/// frame of extents `(w, h)` (the source frame's), rotated by `rotation`
/// (clockwise, the render's own turn), into the rotated frame. `0` is the
/// identity (no y-flip: the engine's box is y-up baseline-origin); `90` ->
/// `(y, W-x-w, h, w)`; `180` -> `(W-x-w, H-y-h, w, h)`; `270` ->
/// `(H-y-h, x, h, w)`. Every box on the page rides this one rule, so the
/// composition property (r then 360-r is the identity, the second application
/// in the rotated frame's own swapped extents) holds at box level.
pub(crate) fn rotate_box_forward(
    b: (f32, f32, f32, f32),
    frame: (f32, f32),
    rotation: i32,
) -> (f32, f32, f32, f32) {
    let (x, y, w, h) = b;
    let (fw, fh) = frame;
    match rotation {
        90 => (y, fw - x - w, h, w),
        180 => (fw - x - w, fh - y - h, w, h),
        270 => (fh - y - h, x, h, w),
        _ => (x, y, w, h),
    }
}

/// One page's render frames: the visible box the analysis was normalized into,
/// its declared rotation, and the displayed extent that rotation produces.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct DisplayFrame {
    /// The unrotated visible extent `(width, height)`.
    visible: (f32, f32),
    /// The displayed extent: `visible` with its sides swapped on a quarter turn.
    display: (f32, f32),
    /// The page's declared rotation, normalized to `{0, 90, 180, 270}`.
    rotation: i32,
}

impl DisplayFrame {
    /// Resolve the page's frames, or `None` when the visible extent is not
    /// finite and positive or the declared rotation is not a quarter turn:
    /// there is no frame to project into, so there is no layout either.
    pub(super) fn new(visible: (f32, f32), rotation: i32) -> Option<Self> {
        let usable =
            visible.0.is_finite() && visible.1.is_finite() && visible.0 > 0.0 && visible.1 > 0.0;
        if !usable {
            return None;
        }
        let rotation = rotation.rem_euclid(360);
        if !matches!(rotation, 0 | 90 | 180 | 270) {
            return None;
        }
        Some(Self {
            visible,
            display: quarter_turn_extent(visible, rotation),
            rotation,
        })
    }

    /// The displayed extent `(width, height)`.
    pub(super) fn display_extent(&self) -> (f32, f32) {
        self.display
    }

    /// The displayed page as a box.
    pub(super) fn display_box(&self) -> DisplayBox {
        DisplayBox::new(0.0, 0.0, self.display.0, self.display.1)
    }

    /// The turn a reader applies to the displayed page so text drawn at
    /// `content_rotation` reads upright.
    pub(super) fn display_rotation(&self, content_rotation: i32) -> i32 {
        (content_rotation - self.rotation).rem_euclid(360)
    }

    /// The upright extent `(width, height)` of the frame reached by
    /// `display_rotation`.
    pub(super) fn local_extent(&self, display_rotation: i32) -> (f32, f32) {
        quarter_turn_extent(self.display, display_rotation)
    }

    /// Project one raw span box into the frames the analysis reads.
    pub(super) fn project(
        &self,
        raw: (f32, f32, f32, f32),
        content_rotation: i32,
    ) -> SpanProjection {
        let display_rotation = self.display_rotation(content_rotation);
        let display = rotate_box_forward(
            physical_hull(raw, content_rotation),
            self.visible,
            self.rotation,
        );
        let local = rotate_box_forward(display, self.display, display_rotation);
        SpanProjection {
            display: self.display_box().intersect(DisplayBox::of(display)),
            local: clip_to_frame(local, self.local_extent(display_rotation)),
            display_rotation,
        }
    }
}

/// One span's boxes in the frames the analysis reads.
#[derive(Clone, Copy, Debug)]
pub(super) struct SpanProjection {
    /// The run's physical box in display space, clipped to the displayed page:
    /// the box a reader sees, and the extent a mixed-orientation frame has to
    /// be disjoint from its neighbours in.
    pub(super) display: DisplayBox,
    /// The run's box in its own upright reading frame, `(x, y, w, h)` with the
    /// box's bottom edge on the baseline again and its extent clipped to the
    /// frame so margin ink cannot widen the content.
    pub(super) local: (f32, f32, f32, f32),
    /// The turn that took display space into that reading frame.
    pub(super) display_rotation: i32,
}

impl SpanProjection {
    /// The placeholder a run with no text at all carries: it is never placed,
    /// and every reader of a box skips runs with no ink, so it needs none.
    fn unplaced() -> Self {
        Self {
            display: DisplayBox::new(0.0, 0.0, 0.0, 0.0),
            local: (0.0, 0.0, 0.0, 0.0),
            display_rotation: 0,
        }
    }

    /// Whether the run's ink touches the displayed page at all.
    pub(super) fn is_on_page(&self) -> bool {
        self.display.x1 > self.display.x0 && self.display.y1 > self.display.y0
    }
}

/// Project one span across the seam, or `None` when its geometry violates a
/// boundary guard and the whole page must decline.
///
/// The guards run before any projection: a box that is not a finite positive
/// run cannot be turned into ink, and a run the detector cannot read upright
/// cannot sit in any frame. Page furniture is exempt from the orientation
/// guards (a rotated stamp is furniture whatever angle it leans at) but not
/// from the geometry ones.
pub(super) fn project_span(display: &DisplayFrame, span: &SpanInput<'_>) -> Option<SpanProjection> {
    if span.text.is_empty() {
        return Some(SpanProjection::unplaced());
    }
    let (x, y, width, height) = span.bbox;
    let finite = [x, y, width, height, span.font_size, span.rotation_degrees]
        .into_iter()
        .all(f32::is_finite);
    if !finite || width <= 0.0 || height <= 0.0 || span.font_size <= 0.0 {
        return None;
    }
    let content_rotation = cardinal_rotation(span.rotation_degrees);
    if has_ink(span.text)
        && !span.is_furniture
        && (span.is_mirrored || span.wmode == VERTICAL_WMODE || content_rotation.is_none())
    {
        return None;
    }
    Some(display.project(span.bbox, content_rotation.unwrap_or(0)))
}

/// The run's physical box in raw space, from the engine's unrotated
/// `(baseline x, baseline y, advance, font size)` and the run's content
/// rotation. The four cardinal arms mirror `pdf_oxide::TextSpan::page_bbox`,
/// putting the advance on the axis the writing direction runs along and
/// hanging the font size off the baseline on the correct side so the result
/// is the box a reader sees before any page rotation.
fn physical_hull(raw: (f32, f32, f32, f32), content_rotation: i32) -> (f32, f32, f32, f32) {
    let (x, y, advance, height) = raw;
    match content_rotation {
        90 => (x - height, y, height, advance),
        180 => (x - advance, y - height, advance, height),
        270 => (x, y - advance, height, advance),
        _ => (x, y, advance, height),
    }
}

/// `box_` clipped to the reading frame, the visible part of the run's extent.
///
/// Clipping after the turn is equivalent to clipping the displayed box on both
/// axes first. It keeps the invariant that a reading-frame box lies inside its
/// frame true at the point the box is made, rather than one rounding step away.
/// An untouched box is returned verbatim, so an upright page keeps the engine's
/// extents exactly.
fn clip_to_frame(box_: (f32, f32, f32, f32), extent: (f32, f32)) -> (f32, f32, f32, f32) {
    let right = box_.0 + box_.2;
    let top = box_.1 + box_.3;
    let x0 = box_.0.max(0.0);
    let x1 = right.min(extent.0);
    let y0 = box_.1.max(0.0);
    let y1 = top.min(extent.1);
    if x0 == box_.0 && x1 == right && y0 == box_.1 && y1 == top {
        return box_;
    }
    (x0, y0, (x1 - x0).max(0.0), (y1 - y0).max(0.0))
}

/// The raw box a producer emits for a run that must read at `local` when its
/// content is drawn at `content_rotation` on a page declared `page_rotation`.
/// It is the inverse of [`DisplayFrame::project`], so a fixture can state the
/// reading layout it wants and let the page geometry place the run.
#[cfg(test)]
pub(crate) fn emitted_box(
    local: (f32, f32, f32, f32),
    visible: (f32, f32),
    page_rotation: i32,
    content_rotation: i32,
) -> (f32, f32, f32, f32) {
    let display_extent = quarter_turn_extent(visible, page_rotation);
    let display_rotation = (content_rotation - page_rotation).rem_euclid(360);
    let local_extent = quarter_turn_extent(display_extent, display_rotation);
    // The turn back out of each rotated frame, each in the extents that frame
    // has. `rotate_box_forward` is its own inverse this way.
    let display = rotate_box_forward(local, local_extent, (360 - display_rotation) % 360);
    let hull = rotate_box_forward(display, display_extent, (360 - page_rotation) % 360);
    let (x, y, width, height) = hull;
    match content_rotation {
        90 => (x + width, y, height, width),
        180 => (x + width, y + height, width, height),
        270 => (x, y + height, height, width),
        _ => hull,
    }
}

/// A box in display space, y-up: where a frame's ink physically sits.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct DisplayBox {
    pub(super) x0: f32,
    pub(super) y0: f32,
    pub(super) x1: f32,
    pub(super) y1: f32,
}

impl DisplayBox {
    pub(super) fn new(x0: f32, y0: f32, x1: f32, y1: f32) -> Self {
        Self { x0, y0, x1, y1 }
    }

    /// The box an `(x, y, w, h)` run box covers.
    pub(super) fn of(box_: (f32, f32, f32, f32)) -> Self {
        Self::new(box_.0, box_.1, box_.0 + box_.2, box_.1 + box_.3)
    }

    /// The smallest box covering both.
    pub(super) fn union(self, other: Self) -> Self {
        Self {
            x0: self.x0.min(other.x0),
            y0: self.y0.min(other.y0),
            x1: self.x1.max(other.x1),
            y1: self.y1.max(other.y1),
        }
    }

    /// The overlap with `other`, empty when they miss on either axis.
    pub(super) fn intersect(self, other: Self) -> Self {
        Self {
            x0: self.x0.max(other.x0),
            y0: self.y0.max(other.y0),
            x1: self.x1.min(other.x1),
            y1: self.y1.min(other.y1),
        }
    }

    /// Whether the two boxes share no positive area: they are separated on at
    /// least one axis, which is what lets a folio above the body or a sideways
    /// margin rail beside it read as its own frame.
    pub(super) fn is_disjoint(self, other: Self) -> bool {
        self.x1 <= other.x0 || other.x1 <= self.x0 || self.y1 <= other.y0 || other.y1 <= self.y0
    }

    /// Whether the box sits entirely above `other`, the one ordering decision a
    /// disjoint frame makes about where it reads.
    pub(super) fn is_above(self, other: Self) -> bool {
        self.y0 >= other.y1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn letter(rotation: i32) -> DisplayFrame {
        DisplayFrame::new((612.0, 792.0), rotation).expect("a letter page")
    }

    #[test]
    fn cardinal_rotation_snaps_quarter_turns_and_refuses_every_other_angle() {
        for (degrees, expected) in [
            (0.0, Some(0)),
            (0.4, Some(0)),
            (-0.4, Some(0)),
            (90.0, Some(90)),
            (89.6, Some(90)),
            (90.4, Some(90)),
            (180.0, Some(180)),
            (-90.0, Some(270)),
            (270.0, Some(270)),
            (-180.0, Some(180)),
            (360.0, Some(0)),
        ] {
            assert_eq!(cardinal_rotation(degrees), expected, "{degrees} degrees");
        }
        for degrees in [45.0, 90.6, 89.4, 135.0, -45.0, f32::NAN, f32::INFINITY] {
            assert_eq!(cardinal_rotation(degrees), None, "{degrees} degrees");
        }
    }

    #[test]
    fn a_display_frame_swaps_its_extent_only_on_a_quarter_turn() {
        for (rotation, expected) in [
            (0, (612.0, 792.0)),
            (90, (792.0, 612.0)),
            (180, (612.0, 792.0)),
            (270, (792.0, 612.0)),
            (-90, (792.0, 612.0)),
            (450, (792.0, 612.0)),
        ] {
            let frame = DisplayFrame::new((612.0, 792.0), rotation)
                .unwrap_or_else(|| panic!("{rotation} degrees is a quarter turn"));
            assert_eq!(frame.display_extent(), expected, "{rotation} degrees");
        }
        assert_eq!(DisplayFrame::new((612.0, 792.0), 45), None);
        assert_eq!(DisplayFrame::new((0.0, 792.0), 0), None);
        assert_eq!(DisplayFrame::new((f32::NAN, 792.0), 0), None);
        assert_eq!(DisplayFrame::new((-5.0, 792.0), 0), None);
    }

    #[test]
    fn horizontal_text_reads_at_its_raw_coordinates_whatever_the_page_rotation() {
        // The page turn and the turn back into the run's own frame compose to
        // the identity, so a run drawn upright reports the box the engine gave
        // it: the detector's upright columns read exactly what they read on an
        // unrotated page, on every cardinal page rotation.
        let raw = (100.0, 700.0, 40.0, 10.0);
        for page in [0, 90, 180, 270] {
            let projection = letter(page).project(raw, 0);
            assert_eq!(
                projection.display_rotation,
                (360 - page) % 360,
                "page {page}"
            );
            assert_eq!(projection.local, raw, "page {page}");
        }
    }

    #[test]
    fn every_cardinal_pair_reads_the_same_advance_and_font_size_upright() {
        // A run drawn at any quarter turn is the same run: read in its own
        // upright frame it keeps the 40 pt advance and 10 pt height the engine
        // reported, whatever corner of the page that frame sits in.
        let raw = (100.0, 700.0, 40.0, 10.0);
        for page in [0, 90, 180, 270] {
            let frame = letter(page);
            for content in [0, 90, 180, 270] {
                let projection = frame.project(raw, content);
                assert_eq!(
                    projection.display_rotation,
                    (content - page).rem_euclid(360),
                    "page {page}, content {content}"
                );
                assert_eq!(
                    (projection.local.2, projection.local.3),
                    (raw.2, raw.3),
                    "page {page}, content {content}: upright advance and font size"
                );
            }
        }
    }

    #[test]
    fn text_drawn_at_the_page_rotation_is_already_upright_on_the_display() {
        // Content and page rotation cancel: the reading frame is the display
        // frame itself, so the local box is the displayed box.
        let raw = (100.0, 700.0, 40.0, 10.0);
        for page in [0, 90, 180, 270] {
            let projection = letter(page).project(raw, page);
            assert_eq!(projection.display_rotation, 0, "page {page}");
            assert_eq!(DisplayBox::of(projection.local), projection.display);
        }
    }

    #[test]
    fn content_rotation_reads_upright_within_the_turned_display_frame() {
        // On an unrotated page a run drawn at a cardinal content angle reads
        // upright only once the display is turned by that same angle, so its
        // local box is its physical hull turned forward by that rotation.
        let raw = (300.0, 400.0, 50.0, 10.0);

        let rot90 = letter(0).project(raw, 90);
        assert_eq!(rot90.display_rotation, 90);
        assert_eq!(
            rot90.display,
            DisplayBox::new(290.0, 400.0, 300.0, 450.0),
            "90: the advance runs up the page and the font size hangs left of the baseline"
        );
        // Turned 90: the physical box's bottom edge (x = 290) becomes the local
        // left margin, 612 - 290 - 10 wide from the run's origin.
        assert_eq!(rot90.local, (400.0, 312.0, 50.0, 10.0));

        let rot180 = letter(0).project(raw, 180);
        assert_eq!(rot180.display_rotation, 180);
        assert_eq!(
            rot180.display,
            DisplayBox::new(250.0, 390.0, 300.0, 400.0),
            "180: the advance runs left from x = 300 and the font size hangs below y = 400"
        );
        // Turned 180 in (612, 792): (612 - 300, 792 - 400, 50, 10) = (312, 392, 50, 10).
        assert_eq!(rot180.local, (312.0, 392.0, 50.0, 10.0));

        let rot270 = letter(0).project(raw, 270);
        assert_eq!(rot270.display_rotation, 270);
        assert_eq!(
            rot270.display,
            DisplayBox::new(300.0, 350.0, 310.0, 400.0),
            "270: the advance runs down from y = 400 and the font size hangs right of x = 300"
        );
        // Turned 270 in (612, 792): (792 - 400, 300, 50, 10) = (392, 300, 50, 10).
        assert_eq!(rot270.local, (392.0, 300.0, 50.0, 10.0));
    }

    #[test]
    fn a_cropped_page_frames_its_runs_in_visible_space() {
        // A smaller, non-square visible extent (360 x 300) rotates around its
        // own dimensions and clips runs that would still sit inside Letter.
        let raw = (100.0, 200.0, 40.0, 10.0);

        let rot0 = DisplayFrame::new((360.0, 300.0), 0)
            .expect("a cropped page")
            .project(raw, 0);
        assert_eq!(rot0.display_rotation, 0);
        assert_eq!(rot0.display, DisplayBox::new(100.0, 200.0, 140.0, 210.0));
        assert_eq!(rot0.local, raw);

        let rot90 = DisplayFrame::new((360.0, 300.0), 90)
            .expect("a quarter-turned cropped page")
            .project(raw, 90);
        assert_eq!(rot90.display_rotation, 0);
        assert_eq!(
            rot90.display,
            DisplayBox::new(200.0, 260.0, 240.0, 270.0),
            "90-degree display swaps the 360 x 300 crop to 300 x 360"
        );
        assert_eq!(rot90.local, (200.0, 260.0, 40.0, 10.0));

        let rot180 = DisplayFrame::new((360.0, 300.0), 180)
            .expect("a half-turned cropped page")
            .project(raw, 0);
        assert_eq!(rot180.display_rotation, 180);
        assert_eq!(
            rot180.display,
            DisplayBox::new(220.0, 90.0, 260.0, 100.0),
            "180-degree display mirrors within the 360 x 300 crop"
        );
        assert_eq!(rot180.local, raw);

        let rot270 = DisplayFrame::new((360.0, 300.0), 270)
            .expect("a 270-degree cropped page")
            .project(raw, 270);
        assert_eq!(rot270.display_rotation, 0);
        assert_eq!(
            rot270.display,
            DisplayBox::new(100.0, 100.0, 140.0, 110.0),
            "270-degree display turns against the 300 pt crop height"
        );
        assert_eq!(rot270.local, (100.0, 100.0, 40.0, 10.0));

        // A run outside 360 x 300 is off-page on every turn even though it sits
        // inside a full 612 x 792 Letter page.
        let outside = (380.0, 200.0, 40.0, 10.0);
        for page in [0, 90, 180, 270] {
            assert!(letter(page).project(outside, 0).is_on_page(), "page {page}");
            assert!(
                !DisplayFrame::new((360.0, 300.0), page)
                    .expect("a cropped page")
                    .project(outside, 0)
                    .is_on_page(),
                "page {page}: clipped outside the smaller crop"
            );
        }

        // A run straddling the crop edge is clipped to the crop width.
        let straddling = (340.0, 200.0, 40.0, 10.0);
        assert_eq!(letter(0).project(straddling, 0).local, straddling);
        assert_eq!(
            DisplayFrame::new((360.0, 300.0), 0)
                .expect("a cropped page")
                .project(straddling, 0)
                .local,
            (340.0, 200.0, 20.0, 10.0)
        );
    }

    #[test]
    fn the_projection_clips_margin_ink_to_its_own_frame() {
        let frame = letter(0);
        let left = frame.project((-30.0, 700.0, 100.0, 10.0), 0);
        assert_eq!(
            left.local,
            (0.0, 700.0, 70.0, 10.0),
            "the part of the run inside the frame keeps its width"
        );
        let right = frame.project((600.0, 700.0, 40.0, 10.0), 0);
        assert_eq!(right.local, (600.0, 700.0, 12.0, 10.0));
        let bottom = frame.project((100.0, -5.0, 40.0, 10.0), 0);
        assert_eq!(
            bottom.local,
            (100.0, 0.0, 40.0, 5.0),
            "only the visible height informs row geometry"
        );
        let top = frame.project((100.0, 787.0, 40.0, 10.0), 0);
        assert_eq!(top.local, (100.0, 787.0, 40.0, 5.0));
        let beyond = frame.project((-30.0, 700.0, 20.0, 10.0), 0);
        assert_eq!(beyond.local.2, 0.0);
        assert!(!beyond.is_on_page());
    }

    #[test]
    fn a_run_off_the_displayed_page_reports_no_ink_on_it() {
        let frame = letter(0);
        assert!(frame.project((100.0, 700.0, 40.0, 10.0), 0).is_on_page());
        assert!(!frame.project((100.0, 800.0, 40.0, 10.0), 0).is_on_page());
        assert!(!frame.project((-100.0, 700.0, 40.0, 10.0), 0).is_on_page());
        // The page turn moves which raw corner is on the display.
        let turned = letter(90);
        assert!(turned.project((100.0, 700.0, 40.0, 10.0), 0).is_on_page());
        assert!(!turned.project((100.0, 800.0, 40.0, 10.0), 0).is_on_page());
    }

    #[test]
    fn disjoint_frames_describe_an_above_frame_a_beside_frame_and_an_overlap() {
        let body = DisplayBox::new(72.0, 528.0, 300.0, 670.0);
        let folio_above = DisplayBox::new(72.0, 700.0, 120.0, 712.0);
        let rail_beside = DisplayBox::new(320.0, 400.0, 330.0, 600.0);
        let label_inside = DisplayBox::new(100.0, 600.0, 200.0, 620.0);

        assert!(folio_above.is_disjoint(body));
        assert!(folio_above.is_above(body));
        assert!(!body.is_above(folio_above));

        assert!(rail_beside.is_disjoint(body));
        assert!(!rail_beside.is_above(body));

        assert!(!label_inside.is_disjoint(body));
        assert!(!label_inside.is_above(body));

        // Touching edges share no area, so an adjoining row is still disjoint.
        let touching = DisplayBox::new(72.0, 670.0, 300.0, 680.0);
        assert!(touching.is_disjoint(body));
        assert!(touching.is_above(body));
    }

    #[test]
    fn a_box_union_covers_both_inputs() {
        let a = DisplayBox::new(10.0, 20.0, 30.0, 40.0);
        let b = DisplayBox::new(-5.0, 25.0, 20.0, 60.0);
        let union = a.union(b);
        assert_eq!(
            (union.x0, union.y0, union.x1, union.y1),
            (-5.0, 20.0, 30.0, 60.0)
        );
        let overlap = a.intersect(b);
        assert_eq!(
            (overlap.x0, overlap.y0, overlap.x1, overlap.y1),
            (10.0, 25.0, 20.0, 40.0)
        );
    }
}
