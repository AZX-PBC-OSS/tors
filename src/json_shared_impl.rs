//! Crate-private helpers shared by the two canonical JSON emitters
//! (`canon_impl` and `jcs_impl`): iterative teardown of deeply nested value
//! trees and allocation-free decimal spellings for `i64` leaves.
//!
//! Both emitters keep their own string escaping, key ordering, and number
//! policy; only these two invariants live here.

/// Tears a tree down iteratively, moving each container node's children onto
/// a heap work stack through `drain_children`. A recursive `Drop` over a
/// deeply nested tree would overflow the call stack at the depths both
/// emitters support, so nesting never recurses on teardown.
pub(crate) fn drop_iteratively<T>(
    root: &mut T,
    mut drain_children: impl FnMut(&mut T, &mut Vec<T>),
) {
    let mut stack = Vec::new();
    drain_children(root, &mut stack);
    while let Some(mut node) = stack.pop() {
        drain_children(&mut node, &mut stack);
    }
}

/// An `i64` spelled as plain decimal ASCII in a fixed stack buffer, sized for
/// every `i64` including `i64::MIN` (`-` plus 19 magnitude digits).
///
/// The digits are written right-to-left from `unsigned_abs()`, so formatting
/// never allocates on the number-heavy path.
pub(crate) struct DecimalInt {
    buffer: [u8; 20],
    start: usize,
}

impl DecimalInt {
    pub(crate) fn new(value: i64) -> Self {
        let mut buffer = [0u8; 20];
        let mut magnitude = value.unsigned_abs();
        let mut position = buffer.len();
        loop {
            position -= 1;
            buffer[position] = b'0' + (magnitude % 10) as u8;
            magnitude /= 10;
            if magnitude == 0 {
                break;
            }
        }
        if value < 0 {
            position -= 1;
            buffer[position] = b'-';
        }
        Self {
            buffer,
            start: position,
        }
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.buffer[self.start..]
    }

    pub(crate) fn as_str(&self) -> &str {
        // Every byte is an ASCII digit or '-', so the slice is valid UTF-8.
        std::str::from_utf8(self.as_bytes()).expect("decimal spelling is ASCII")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jcs_impl::{JCS_MAX_SAFE_INT, JCS_MIN_SAFE_INT};

    #[test]
    fn decimal_spelling_matches_std_display_at_every_boundary() {
        let mut values = vec![
            0,
            1,
            -1,
            JCS_MIN_SAFE_INT,
            JCS_MAX_SAFE_INT,
            JCS_MIN_SAFE_INT - 1,
            JCS_MAX_SAFE_INT + 1,
            i64::MAX - 1,
            i64::MAX,
            i64::MIN + 1,
            i64::MIN,
        ];
        for exponent in 0..=18 {
            let power = 10i64.pow(exponent);
            values.extend([power, power - 1, -power, -(power - 1)]);
        }
        for value in values {
            let decimal = DecimalInt::new(value);
            let expected = value.to_string();
            assert_eq!(decimal.as_str(), expected, "{value}");
            assert_eq!(decimal.as_bytes(), expected.as_bytes(), "{value}");
        }
    }
}
