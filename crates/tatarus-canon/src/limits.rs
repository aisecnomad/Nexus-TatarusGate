//! Limits on the work one JSON text may cause.

use tatarus_core::limits::{implementation, size};

/// What one JSON text may cost to read.
///
/// [`parse`](crate::parse) checks all three limits while it reads, so an input
/// that breaks one is refused after work in proportion to the limit and never
/// in proportion to what the input asked for.
///
/// The fields are public so that a route can take the defaults and change one
/// of them:
///
/// ```
/// use tatarus_canon::Limits;
/// use tatarus_core::limits::size;
///
/// let a2a = Limits { max_bytes: size::A2A_REQUEST_MAX, ..Limits::DEFAULT };
/// assert_eq!(a2a.max_depth, Limits::DEFAULT.max_depth);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Largest input, in bytes.
    pub max_bytes: usize,
    /// Deepest nesting of arrays and objects. A scalar on its own is at depth
    /// 0, and each array or object around a value adds one. Whatever this
    /// field says, nothing is read deeper than [`Limits::MAX_DEPTH`].
    pub max_depth: usize,
    /// Most values. Every scalar, array and object counts as one, and so does
    /// every member of an object, on top of the member's value.
    pub max_nodes: usize,
}

impl Limits {
    /// The deepest nesting any `Limits` can allow.
    ///
    /// The tokenizer underneath (`serde_json`) recurses once per level and
    /// refuses the 128th level by itself. This ceiling is one below the
    /// deepest level it accepts, so the check made in this crate is always
    /// the one that fires, and how far the parser recurses never depends on
    /// another crate's default.
    pub const MAX_DEPTH: usize = 126;

    /// The limits of an MCP control or `tools/call` request: 1 MiB, 64 levels
    /// and 200,000 values.
    pub const DEFAULT: Self = Self::new(
        size::MCP_REQUEST_MAX,
        implementation::JSON_MAX_DEPTH,
        implementation::JSON_MAX_NODES,
    );

    /// Builds limits. A `max_depth` above [`Limits::MAX_DEPTH`] is lowered to
    /// it: a caller may ask for less depth than the ceiling, never for more.
    #[must_use]
    pub const fn new(max_bytes: usize, max_depth: usize, max_nodes: usize) -> Self {
        Self {
            max_bytes,
            max_depth: clamp_depth(max_depth),
            max_nodes,
        }
    }

    /// The depth [`parse`](crate::parse) enforces. The fields are public, so
    /// a value built without [`Limits::new`] is clamped here as well.
    pub(crate) const fn effective_depth(&self) -> usize {
        clamp_depth(self.max_depth)
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

const fn clamp_depth(max_depth: usize) -> usize {
    if max_depth > Limits::MAX_DEPTH {
        Limits::MAX_DEPTH
    } else {
        max_depth
    }
}

// The default depth comes from another crate. If it were ever raised above the
// ceiling, the default would silently mean something else, so that change must
// not compile.
const _: () = assert!(implementation::JSON_MAX_DEPTH <= Limits::MAX_DEPTH);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_limits_are_the_documented_ones() {
        assert_eq!(Limits::DEFAULT.max_bytes, 1024 * 1024);
        assert_eq!(Limits::DEFAULT.max_depth, 64);
        assert_eq!(Limits::DEFAULT.max_nodes, 200_000);
        assert_eq!(Limits::default(), Limits::DEFAULT);
    }

    #[test]
    fn depth_is_clamped_to_the_ceiling_however_the_limits_are_built() {
        assert_eq!(Limits::new(1, 5_000, 1).max_depth, Limits::MAX_DEPTH);
        assert_eq!(Limits::new(1, 7, 1).max_depth, 7);
        let literal = Limits {
            max_bytes: 1,
            max_depth: usize::MAX,
            max_nodes: 1,
        };
        assert_eq!(literal.effective_depth(), Limits::MAX_DEPTH);
        assert_eq!(Limits::new(1, 0, 1).effective_depth(), 0);
    }
}
