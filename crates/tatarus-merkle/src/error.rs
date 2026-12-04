//! Why a proof is refused, and why a tree cannot grow.

/// Why an inclusion or consistency proof is not accepted, or cannot be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ProofError {
    /// A size or an index is outside what the tree can hold, or the sizes are
    /// the wrong way round. This is a fault in the question, not in a proof.
    #[error("a tree size or a leaf index is out of range")]
    OutOfRange,
    /// The proof has fewer or more hashes than the sizes call for.
    #[error("the proof has the wrong number of hashes for these sizes")]
    WrongLength,
    /// The hashes of the proof do not lead to the root that was given.
    #[error("the proof does not lead to the given root")]
    RootMismatch,
}

/// The tree already holds [`MAX_TREE_SIZE`](crate::MAX_TREE_SIZE) leaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the tree already holds the largest number of leaves it may")]
pub struct TreeFull;
