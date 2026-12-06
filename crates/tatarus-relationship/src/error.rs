//! Error types for relationship store operations.

/// Errors from relationship store operations.
#[derive(Debug, thiserror::Error)]
pub enum RelationshipError {
    /// The store could not be reached or returned an error.
    #[error("store unavailable: {0}")]
    Unavailable(String),

    /// The consistency token is invalid or expired.
    #[error("invalid consistency token")]
    InvalidZookie,

    /// The object type is not recognised by the schema.
    #[error("unknown object type: {0}")]
    UnknownObjectType(String),

    /// The relation is not defined for the given object type.
    #[error("unknown relation '{relation}' on type '{object_type}'")]
    UnknownRelation {
        /// The object type.
        object_type: String,
        /// The relation name.
        relation: String,
    },
}
