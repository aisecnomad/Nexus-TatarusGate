//! The Registry's cumulative limit on a tool: the running totals a call of the
//! tool is under, and the amount the call spends, read from the canonical
//! bytes of its request (specification, *High-impact actions*, "Limits are
//! cumulative").
//!
//! The Registry records at most one cumulative limit per tool: the argument
//! whose values are summed, a window, and a ceiling in minor units. The Token
//! Service copies it, with the names of the tenant, backend and tool, into a
//! [`ToolLimit`], and gives [`mint`](crate::mint) its [`limits`] and the
//! call's [`spend`].
//!
//! - **The totals.** The Registry's ceiling and window apply to two running
//!   totals: that of the user the call is for, and that of the agent that
//!   makes it. A total over every user under the same ceiling would always
//!   bind before either of them, so the Registry's limit does not set one.
//!   Both are kept under one name per tool, which includes the tenant, so
//!   tenants and tools never share a total.
//! - **The amount** is read from the bytes that will be forwarded, never from
//!   what another component says the call spends. The bytes must be the
//!   canonical form of one `tools/call` request for this tool. The argument
//!   must be a JSON integer from 1 to 2^53 - 1, in the same minor units as
//!   the ceiling. Anything else is refused: a missing argument, a string, a
//!   fraction, a negative number, an integer too large to be exact, and zero,
//!   which some backends read as "everything".
//! - **The request.** The spend carries the SHA-256 digest of the same bytes.
//!   The mint refuses the call unless its dispatch intent recorded that
//!   digest, so the amount reserved is the amount in the request the Engine
//!   committed to before the mint.
//!
//! [`limits`]: ToolLimit::limits
//! [`spend`]: ToolLimit::spend

use std::time::Duration;

use tatarus_canon::{Limits, Value, parse, to_canonical_bytes};
use tatarus_core::{BackendName, Namespace, OperationId, Reason, ToolName};
use tatarus_crypto::sha256;

use crate::limits::{Counter, Limit, LimitError, LimitId, Spend};

/// The method of the only requests a tool's limit reads.
const TOOLS_CALL: &str = "tools/call";

/// The Registry's cumulative limit on one tool, as the Token Service read it
/// from the tool's entry in the tenant's Registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolLimit<'a> {
    /// The tenant: the namespace of the backend's entry.
    pub namespace: &'a Namespace,
    /// The backend's entry.
    pub backend: &'a BackendName,
    /// The tool.
    pub tool: &'a ToolName,
    /// The argument whose values are summed.
    pub argument: &'a str,
    /// The ceiling of each running total, in minor units.
    pub ceiling: u64,
    /// How far back each running total reaches.
    pub window: Duration,
}

impl ToolLimit<'_> {
    /// The running totals every call of the tool is under: its user's and
    /// its agent's, each with the Registry's ceiling and window.
    ///
    /// # Errors
    /// [`LimitError::EmptyWindow`] for a window of no length, which a loaded
    /// Registry never has.
    pub fn limits(&self) -> Result<[Limit; 2], LimitError> {
        // `/` and `:` are in none of the three alphabets, so the name is
        // unambiguous.
        let id = LimitId::parse(&format!(
            "tool:{}/{}/{}",
            self.namespace.as_str(),
            self.backend.as_str(),
            self.tool.as_str()
        ))?;
        Ok([
            Limit::new(id.clone(), Counter::User, self.ceiling, self.window)?,
            Limit::new(id, Counter::Agent, self.ceiling, self.window)?,
        ])
    }

    /// What the call of `operation` spends: the [`amount`](Self::amount) in
    /// `canonical`, the canonical bytes of its request, and the digest of
    /// those same bytes, which the mint compares with the request digest of
    /// the call's dispatch intent.
    ///
    /// # Errors
    /// As [`amount`](Self::amount).
    pub fn spend<'o>(
        &self,
        operation: &'o OperationId,
        canonical: &[u8],
    ) -> Result<Spend<'o>, SpendError> {
        let amount = self.amount(canonical)?;
        Ok(Spend {
            operation,
            amount,
            request: sha256(canonical),
        })
    }

    /// The amount a call spends: the limit's argument in `canonical`, the
    /// canonical bytes of the call's request, which are the bytes that will
    /// be forwarded.
    ///
    /// # Errors
    /// - [`SpendError::NotCanonical`] when `canonical` is not the canonical
    ///   form of one JSON value.
    /// - [`SpendError::NotThisTool`] when it is not a `tools/call` request
    ///   for this tool.
    /// - [`SpendError::Ambiguous`] when its arguments have another member
    ///   that a reader which ignores case would take for the argument.
    /// - [`SpendError::NoAmount`] when its arguments do not have the limit's
    ///   argument.
    /// - [`SpendError::NotAnAmount`] when the argument is not an integer from
    ///   1 to 2^53 - 1.
    pub fn amount(&self, canonical: &[u8]) -> Result<u64, SpendError> {
        let request = parse(canonical, &Limits::DEFAULT).map_err(|_| SpendError::NotCanonical)?;
        // What is read here must be exactly what is forwarded. Bytes that are
        // not their own canonical form could be read one way here and another
        // way by the backend.
        if to_canonical_bytes(&request) != canonical {
            return Err(SpendError::NotCanonical);
        }
        let Some(req_obj) = request.as_object() else {
            return Err(SpendError::NotThisTool);
        };
        if has_folded_collision(req_obj, "method") {
            return Err(SpendError::Ambiguous);
        }
        if req_obj.get("method").and_then(Value::as_str) != Some(TOOLS_CALL) {
            return Err(SpendError::NotThisTool);
        }
        if has_folded_collision(req_obj, "params") {
            return Err(SpendError::Ambiguous);
        }
        let params_obj = req_obj.get("params").and_then(Value::as_object);
        if let Some(params) = params_obj
            && has_folded_collision(params, "name")
        {
            return Err(SpendError::Ambiguous);
        }
        if params_obj
            .and_then(|params| params.get("name"))
            .and_then(Value::as_str)
            != Some(self.tool.as_str())
        {
            return Err(SpendError::NotThisTool);
        }
        if let Some(params) = params_obj
            && has_folded_collision(params, "arguments")
        {
            return Err(SpendError::Ambiguous);
        }
        let arguments = params_obj.and_then(|params| params.get("arguments"));
        // A backend that matches member names ignoring case, as Go's
        // `encoding/json` does, takes the last of `amountMinor` and
        // `amountminor` for one field, which need not be the one read here.
        // The pinned schema refuses such a member at gate 4; the Token
        // Service does not rely on that for the amount it reserves.
        if let Some(members) = arguments.and_then(Value::as_object)
            && has_folded_collision(members, self.argument)
        {
            return Err(SpendError::Ambiguous);
        }
        match arguments.and_then(|arguments| arguments.get(self.argument)) {
            None => Err(SpendError::NoAmount),
            Some(Value::Number(number)) => number
                .as_u64()
                .filter(|amount| *amount > 0)
                .ok_or(SpendError::NotAnAmount),
            Some(_) => Err(SpendError::NotAnAmount),
        }
    }
}

fn has_folded_collision(members: &tatarus_canon::Object, canonical_name: &str) -> bool {
    let key = fold_key(canonical_name);
    members
        .iter()
        .any(|(name, _)| name != canonical_name && fold_key(name) == key)
}

/// Why the amount of a call under a tool's limit could not be read. The call
/// is refused: a call whose spend is unknown is never sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SpendError {
    /// The bytes are not the canonical form of one JSON value.
    #[error("the request is not in canonical form")]
    NotCanonical,
    /// The request is not a `tools/call` request for the limit's tool.
    #[error("the request is not a call of the limited tool")]
    NotThisTool,
    /// The call's arguments have another member whose name differs from the
    /// argument's only in case, which a backend could read instead.
    #[error("the call names its amount more than once")]
    Ambiguous,
    /// The call's arguments do not have the limit's argument.
    #[error("the call names no amount")]
    NoAmount,
    /// The argument is not an integer from 1 to 2^53 - 1.
    #[error("the amount is not a positive whole number of minor units")]
    NotAnAmount,
}

impl SpendError {
    /// The reason the caller is given. Each of these is a call that the
    /// Token Service cannot account for, so each is a policy error.
    #[must_use]
    pub const fn reason(self) -> Reason {
        match self {
            Self::NotCanonical
            | Self::NotThisTool
            | Self::Ambiguous
            | Self::NoAmount
            | Self::NotAnAmount => Reason::PolicyError,
        }
    }
}

/// How many times [`fold_key`] applies its mapping, which reaches a fixed
/// point after two for every `char`.
const FOLD_ROUNDS: usize = 2;

/// The key under which two member names are one name to a reader that
/// ignores case: each `char` mapped to its uppercase form and that to its
/// lowercase form, twice, with the full Unicode mappings. It joins what Go's
/// simple case folding joins (`K`, `k` and the Kelvin sign; `S`, `s` and the
/// long s), and more. Joining more refuses more and never misses.
///
/// This is `tatarus-schema`'s key for the same question, repeated here so that
/// the Token Service's own reading of an amount does not depend on another
/// component having refused the request.
fn fold_key(name: &str) -> String {
    let mut key = name.to_owned();
    for _ in 0..FOLD_ROUNDS {
        key = key
            .chars()
            .flat_map(char::to_uppercase)
            .flat_map(char::to_lowercase)
            .collect();
    }
    key
}
