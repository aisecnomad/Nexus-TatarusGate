//! Limits on the work a schema and its validation may cause.

/// What a schema may cost to compile, and how much a failed validation says.
///
/// [`compile`](crate::compile) checks every limit while it reads the schema,
/// so a schema that breaks one is refused after work in proportion to the
/// limit and never in proportion to what the schema asked for.
///
/// The fields are public so that a deployment can take the defaults and
/// change one of them. A field cannot be set beyond a ceiling, however the
/// value is built: the ceiling is applied when the limit is used, because a
/// caller can write a struct literal that skips any constructor.
///
/// ```
/// use tatarus_schema::Limits;
///
/// let strict = Limits { max_errors: 4, ..Limits::DEFAULT };
/// assert_eq!(strict.max_schema_depth, Limits::DEFAULT.max_schema_depth);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Largest schema, counted in bytes of its canonical JSON form (RFC 8785).
    /// Ceiling: 1 MiB.
    pub max_schema_bytes: usize,
    /// Deepest nesting of subschemas, and, after references are followed, the
    /// longest chain of subschemas that apply to one and the same instance
    /// value. The root schema is at depth 0. Ceiling: 32.
    pub max_schema_depth: usize,
    /// Most subschemas, counting `true` and `false` and the entries of
    /// `$defs` and `definitions`. Ceiling: 100,000.
    pub max_schema_nodes: usize,
    /// Most `$ref` hops in a chain of subschemas that apply to one and the
    /// same instance value. Ceiling: 32.
    pub max_ref_depth: usize,
    /// Most violations one failed validation lists. Beyond it validation
    /// stops and reports that the list is cut. Ceiling: 256, floor: 1.
    pub max_errors: usize,
}

/// The ceiling of [`Limits::max_schema_bytes`].
const CEILING_BYTES: usize = 1024 * 1024;
/// The ceiling of [`Limits::max_schema_depth`] and [`Limits::max_ref_depth`].
///
/// Validation recurses once for each subschema in a chain that applies to one
/// value, for each of the 126 levels of an instance, so this number sets the
/// stack that validation needs. At 32, an unoptimised build needs between 1 and
/// 1.5 MiB in the worst case, which fits the 2 MiB of a runtime worker thread.
/// At 64 it needs between 2.5 and 3 MiB and overflows that stack, which aborts
/// the process. The default is the ceiling, so nobody can configure a gateway
/// into that. Compilation recurses once per level too.
const CEILING_DEPTH: usize = 32;
/// The ceiling of [`Limits::max_schema_nodes`].
const CEILING_NODES: usize = 100_000;
/// The ceiling of [`Limits::max_errors`].
const CEILING_ERRORS: usize = 256;

impl Limits {
    /// The default limits: 64 KiB of canonical JSON, 32 levels, 10,000
    /// subschemas, 16 reference hops and 16 violations.
    pub const DEFAULT: Self = Self {
        max_schema_bytes: 64 * 1024,
        max_schema_depth: 32,
        max_schema_nodes: 10_000,
        max_ref_depth: 16,
        max_errors: 16,
    };

    /// The size limit that is applied.
    pub(crate) const fn schema_bytes(&self) -> usize {
        min(self.max_schema_bytes, CEILING_BYTES)
    }

    /// The depth limit that is applied.
    pub(crate) const fn schema_depth(&self) -> usize {
        min(self.max_schema_depth, CEILING_DEPTH)
    }

    /// The node limit that is applied.
    pub(crate) const fn schema_nodes(&self) -> usize {
        min(self.max_schema_nodes, CEILING_NODES)
    }

    /// The reference-depth limit that is applied.
    pub(crate) const fn ref_depth(&self) -> usize {
        min(self.max_ref_depth, CEILING_DEPTH)
    }

    /// The error limit that is applied: at least one, so that a failed
    /// validation can always say where.
    pub(crate) const fn errors(&self) -> usize {
        let capped = min(self.max_errors, CEILING_ERRORS);
        if capped == 0 { 1 } else { capped }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

const fn min(a: usize, b: usize) -> usize {
    if a < b { a } else { b }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_limits_are_the_documented_ones() {
        assert_eq!(Limits::DEFAULT.max_schema_bytes, 64 * 1024);
        assert_eq!(Limits::DEFAULT.max_schema_depth, 32);
        assert_eq!(Limits::DEFAULT.max_schema_nodes, 10_000);
        assert_eq!(Limits::DEFAULT.max_ref_depth, 16);
        assert_eq!(Limits::DEFAULT.max_errors, 16);
        assert_eq!(Limits::default(), Limits::DEFAULT);
    }

    #[test]
    fn ceilings_apply_however_the_limits_are_built() {
        let huge = Limits {
            max_schema_bytes: usize::MAX,
            max_schema_depth: usize::MAX,
            max_schema_nodes: usize::MAX,
            max_ref_depth: usize::MAX,
            max_errors: usize::MAX,
        };
        assert_eq!(huge.schema_bytes(), CEILING_BYTES);
        assert_eq!(huge.schema_depth(), CEILING_DEPTH);
        assert_eq!(huge.schema_nodes(), CEILING_NODES);
        assert_eq!(huge.ref_depth(), CEILING_DEPTH);
        assert_eq!(huge.errors(), CEILING_ERRORS);
    }

    #[test]
    fn a_failed_validation_can_always_list_one_violation() {
        let none = Limits {
            max_errors: 0,
            ..Limits::DEFAULT
        };
        assert_eq!(none.errors(), 1);
    }
}
