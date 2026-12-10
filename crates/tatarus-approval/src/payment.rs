//! Transaction confirmation for a payment (`APR-069`, `APR-070`, `APR-077`).
//!
//! Where a browser offers Secure Payment Confirmation, the browser shows the
//! payee and the amount in a dialog of its own and writes what it showed into
//! the client data the authenticator signs. A signing page that lies about the
//! request cannot change the dialog's text without changing the signed bytes.
//! This module is the Token Service's half of that: it reads the payee and the
//! amount out of the signed client data and compares them with the ticket's.
//!
//! # What is checked
//!
//! [`verify_payment_assertion`] runs every check of
//! [`verify_assertion`](crate::verify_assertion) with one difference, and then
//! four more.
//!
//! - `clientDataJSON.type` must be `"payment.get"`. The standard verifier
//!   accepts only `"webauthn.get"`, so neither ceremony's response passes for
//!   the other.
//! - After the signature and the counter have been checked, the `payment`
//!   member must name this relying party and this origin as the top-level one,
//!   the ticket's payee and no payee origin, the ticket's currency and amount,
//!   and the instrument name and icon this deployment passes. It must carry no
//!   logos, because this deployment passes none.
//!
//! The comparison comes after the signature so that a payee or amount mismatch
//! is only ever reported for a response a registered key signed. That makes
//! [`AssertionError::PayeeMismatch`] and [`AssertionError::AmountMismatch`]
//! evidence of a lying page, and worth an alert, where a mismatch in unsigned
//! bytes would be noise anyone could send.
//!
//! # Who may skip the dialog
//!
//! The page chooses which ceremony it runs, and the Token Service cannot see
//! which browser it ran in. A ticket therefore says, when it is registered,
//! whether a payment confirmation is required ([`PaymentPolicy`]):
//!
//! - [`PaymentPolicy::Required`]: the ticket's terms are read from its own
//!   arguments at registration, and a registration whose terms cannot be read
//!   is refused, so the agent that chose the arguments cannot choose to have
//!   no terms. [`Ticket::record_assertion`] then accepts only an assertion
//!   that [`verify_payment_assertion`] confirmed against those terms. The
//!   price is that an approver whose browser has no payment dialog cannot
//!   approve the ticket at all.
//! - [`PaymentPolicy::NotRequired`], the default: the standard ceremony is
//!   accepted as well (`APR-077` falls back to it where the browser has no
//!   dialog). A lying page can then run the standard ceremony on purpose, so
//!   for such a ticket the payment dialog is a convenience and not a control.
//!   What stops a lying page there is the code the approver types from the
//!   independent notice, exactly as for any other ticket.
//!
//! A ticket in entry mode needs its code with a payment confirmation as well:
//! [`Ticket::record_assertion`] takes the result of either verifier and makes
//! no exception for this one.
//!
//! # Status of the wire format
//!
//! The member names in [`wire`] were written from memory of the W3C Secure
//! Payment Confirmation specification, which could not be fetched where this
//! crate was built, and not compared with client data captured from a
//! browser: every vector in this crate's tests was written by hand. One name
//! is doubtful (the member that names the relying party may be `rp`, not
//! `rpId`). Until the comparison is made, treat this path as unproven against
//! a real browser. A difference fails closed: the response is refused, so on a
//! [`PaymentPolicy::Required`] ticket the approver cannot approve until the
//! names are corrected, and on any other the approver runs the standard
//! ceremony.
//!
//! # Names
//!
//! A payee name is text the agent chose, shown in a dialog the page cannot
//! forge, so it is held to a plain profile ([`PaymentTerms::from_ticket`]): printable
//! ASCII and the letters of the Latin-1 Supplement and Latin Extended-A
//! blocks, single spaces between words, and nothing else. That leaves out
//! every blank, invisible, joining, combining and right-to-left character and
//! every other script, which is what makes two different payees look alike. A
//! payee in another script cannot be confirmed in the dialog; on a
//! [`PaymentPolicy::Required`] ticket the registration is refused. Widening
//! the profile needs a vetted script table, which is a supply-chain decision.
//! Free text inside the profile is still the agent's text: the structural fix
//! is to show a label looked up from registry data keyed by the account.

use std::collections::BTreeMap;

use tatarus_canon::{Decimal4, Object, Value};
use tatarus_core::Sha256Digest;
use tatarus_registry::{ApproverEntry, Credential};

use crate::digest::ApprovalSubject;
use crate::ticket::Ticket;
use crate::webauthn::{
    AssertionError, AssertionResponse, Ceremony, RelyingParty, VerifiedAssertion, verify_signed,
};

/// The names this module reads from the signed client data.
pub mod wire {
    /// `clientDataJSON.type` of a payment confirmation.
    pub const CEREMONY_TYPE: &str = "payment.get";
    /// The member of the client data that holds what the browser showed.
    pub const PAYMENT: &str = "payment";
    /// The relying party the credential belongs to.
    pub const RP_ID: &str = "rpId";
    /// The origin of the top-level page.
    pub const TOP_ORIGIN: &str = "topOrigin";
    /// The payee's name, as shown.
    pub const PAYEE_NAME: &str = "payeeName";
    /// The payee's origin, as shown. This deployment passes none.
    pub const PAYEE_ORIGIN: &str = "payeeOrigin";
    /// The amount shown: an object of `currency` and `value`.
    pub const TOTAL: &str = "total";
    /// The currency code inside `total`.
    pub const CURRENCY: &str = "currency";
    /// The decimal amount inside `total`, as a string.
    pub const VALUE: &str = "value";
    /// The instrument shown: an object of `displayName` and `icon`.
    pub const INSTRUMENT: &str = "instrument";
    /// The instrument's name inside `instrument`.
    pub const DISPLAY_NAME: &str = "displayName";
    /// The instrument's icon URL inside `instrument`.
    pub const ICON: &str = "icon";
    /// Logos of other parties to the payment. This deployment passes none.
    pub const LOGOS: &str = "paymentEntitiesLogos";
}

/// The most characters a payee name may have.
pub const MAX_PAYEE_NAME_CHARS: usize = 128;

/// The most characters an instrument's display name may have.
pub const MAX_INSTRUMENT_NAME_CHARS: usize = 64;

/// The most bytes an instrument's icon URL may have.
pub const MAX_ICON_URL_BYTES: usize = 2048;

/// Ten-thousandths in one unit.
const UNITS_PER_ONE: u64 = 10_000;

/// The most digits before the decimal point of an amount written as text.
const MAX_INTEGER_DIGITS: usize = 15;

/// The most digits after the decimal point of an amount.
const MAX_FRACTION_DIGITS: usize = 4;

/// The first count of ten-thousandths that has more than fifteen integer
/// digits, which is more than [`PaymentAmount::parse`] reads. An amount at or
/// above it is not one, whichever way it was made, so that the text of every
/// amount reads back as the amount.
const AMOUNT_LIMIT: u64 = 10_000_000_000_000_000_000;

/// An amount of money that is zero or more, held exactly as a count of
/// ten-thousandths. Two spellings of one amount, `12.5` and `12.50`, are the
/// same value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PaymentAmount(u64);

impl PaymentAmount {
    /// Reads an amount written as digits, optionally followed by a point and
    /// one to four digits: `1250`, `12.5`, `0.0001`.
    ///
    /// A sign, an exponent, a leading zero before another digit, a space, a
    /// fifth fractional digit and more than fifteen integer digits are each
    /// refused. An amount that would have to be rounded is not an amount.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let (integer, fraction) = match text.split_once('.') {
            Some((integer, fraction)) => (integer, Some(fraction)),
            None => (text, None),
        };
        let digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
        if !digits(integer)
            || integer.len() > MAX_INTEGER_DIGITS
            || (integer.len() > 1 && integer.starts_with('0'))
        {
            return None;
        }
        let whole = integer.parse::<u64>().ok()?.checked_mul(UNITS_PER_ONE)?;
        let Some(fraction) = fraction else {
            return Some(Self(whole));
        };
        if !digits(fraction) || fraction.len() > MAX_FRACTION_DIGITS {
            return None;
        }
        // Right-pad to four digits: ".5" is 5000 ten-thousandths.
        let mut part = fraction.parse::<u64>().ok()?;
        for _ in fraction.len()..MAX_FRACTION_DIGITS {
            part = part.checked_mul(10)?;
        }
        whole.checked_add(part).map(Self)
    }

    /// An amount from whole minor units and the number of decimal places the
    /// currency counts them in: `from_minor_units(250_000, 2)` is 2500.00.
    ///
    /// `None` when `scale` is more than four or the amount has more than
    /// fifteen integer digits.
    #[must_use]
    pub fn from_minor_units(minor: u64, scale: u32) -> Option<Self> {
        let shift = u32::try_from(MAX_FRACTION_DIGITS)
            .ok()?
            .checked_sub(scale)?;
        minor
            .checked_mul(10_u64.checked_pow(shift)?)
            .and_then(Self::within_limit)
    }

    /// The amount of `units` ten-thousandths, if it has at most fifteen
    /// integer digits.
    const fn within_limit(units: u64) -> Option<Self> {
        if units < AMOUNT_LIMIT {
            Some(Self(units))
        } else {
            None
        }
    }

    /// Reads an amount from a JSON value: a string as [`PaymentAmount::parse`]
    /// reads it, or a number that is an exact decimal of at most four
    /// fractional digits and is not negative. Anything else is `None`.
    #[must_use]
    pub fn from_value(value: &Value) -> Option<Self> {
        match value {
            Value::String(text) => Self::parse(text),
            Value::Number(number) => {
                let exact = Decimal4::from_number(number).ok()?;
                u64::try_from(exact.ten_thousandths())
                    .ok()
                    .and_then(Self::within_limit)
            }
            Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => None,
        }
    }

    /// The count of ten-thousandths.
    #[must_use]
    pub const fn ten_thousandths(self) -> u64 {
        self.0
    }

    /// The amount as text a payment request takes: digits, then a point and
    /// the fractional digits with trailing zeros removed, or no point at all
    /// for a whole amount. [`PaymentAmount::parse`] reads it back.
    #[must_use]
    pub fn to_text(self) -> String {
        let whole = self.0.checked_div(UNITS_PER_ONE).unwrap_or_default();
        let part = self.0.checked_rem(UNITS_PER_ONE).unwrap_or_default();
        if part == 0 {
            return whole.to_string();
        }
        let fraction = format!("{part:04}");
        format!("{whole}.{}", fraction.trim_end_matches('0'))
    }
}

/// What the browser's dialog names as the thing being paid with. The page
/// passes it, the browser shows it and signs it, and the Token Service
/// refuses a response that shows any other, so a lying page cannot use the
/// name or the icon to put its own text or picture in the trusted dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentInstrument {
    display_name: String,
    icon: String,
}

impl PaymentInstrument {
    /// An instrument with the name and icon URL this deployment passes.
    ///
    /// The icon is fetched by the browser, so it must be on the Verifier's
    /// own origin: [`crate::render_signing_page`] refuses a page whose icon is
    /// anywhere else, because a third party's server would see every approval
    /// request and could choose what the dialog shows.
    ///
    /// # Errors
    /// [`PaymentTermsError::Instrument`] when the name is not a plain name
    /// (see the module documentation) of at most [`MAX_INSTRUMENT_NAME_CHARS`]
    /// characters, and when the icon is not an `https://` URL of printable
    /// ASCII at most [`MAX_ICON_URL_BYTES`] long with no `@` or `\` in it.
    pub fn new(display_name: &str, icon: &str) -> Result<Self, PaymentTermsError> {
        let icon_ok = icon.len() <= MAX_ICON_URL_BYTES
            && icon
                .strip_prefix("https://")
                .is_some_and(|rest| !rest.is_empty())
            && icon
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'@' && b != b'\\');
        if !is_plain_name(display_name, MAX_INSTRUMENT_NAME_CHARS) || !icon_ok {
            return Err(PaymentTermsError::Instrument);
        }
        Ok(Self {
            display_name: display_name.to_owned(),
            icon: icon.to_owned(),
        })
    }

    /// The name shown in the dialog.
    #[must_use]
    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    /// The icon URL the browser fetches and shows.
    #[must_use]
    pub fn icon(&self) -> &str {
        &self.icon
    }
}

/// Which members of a tool's arguments hold the payment a ticket is for.
/// The Registry entry of a payment tool is where this belongs; until it
/// records it, the caller supplies it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentMembers {
    /// The argument that holds the payee's name, a string.
    pub payee: String,
    /// The argument that holds the currency code, a string.
    pub currency: String,
    /// The argument that holds the amount, and how it is counted.
    pub amount: AmountMember,
}

/// How a tool's arguments state an amount.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AmountMember {
    /// A decimal amount, as a string or a number: `"12.50"`, `12.5`.
    Decimal {
        /// The argument's name.
        member: String,
    },
    /// A whole count of minor units, such as cents.
    MinorUnits {
        /// The argument's name.
        member: String,
        /// How many decimal places the backend counts each currency's minor
        /// units in. The scale depends on the currency the same arguments
        /// name, so it is a function of that currency and not one number.
        exponents: CurrencyExponents,
    },
}

/// How many decimal places a tool's backend counts each currency it takes in.
///
/// 250000 minor units are 2500.00 in a currency with two decimal places and
/// 250000 in one with none. The currency is an argument the agent chose, so a
/// single scale for the tool would let the agent pick the currency in which
/// the dialog understates the amount a hundredfold. The deployment lists the
/// currencies the tool takes with the exponent its backend counts each in
/// (ISO 4217 and a payment processor can differ for a few currencies, which
/// is why this crate carries no table of its own). A currency that is not
/// listed is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurrencyExponents(BTreeMap<String, u32>);

impl CurrencyExponents {
    /// The most currencies one list holds.
    pub const MAX_ENTRIES: usize = 256;

    /// A list of `(currency, decimal places)` pairs.
    ///
    /// # Errors
    /// [`PaymentTermsError::Currency`] for an empty list, a list longer than
    /// [`CurrencyExponents::MAX_ENTRIES`], a code that is not three capital
    /// ASCII letters, or a currency listed twice; and
    /// [`PaymentTermsError::Amount`] for more than four decimal places.
    pub fn new(entries: &[(&str, u32)]) -> Result<Self, PaymentTermsError> {
        if entries.is_empty() || entries.len() > Self::MAX_ENTRIES {
            return Err(PaymentTermsError::Currency);
        }
        let mut map = BTreeMap::new();
        for (code, places) in entries {
            if !is_currency_code(code) {
                return Err(PaymentTermsError::Currency);
            }
            if !usize::try_from(*places).is_ok_and(|places| places <= MAX_FRACTION_DIGITS) {
                return Err(PaymentTermsError::Amount);
            }
            if map.insert((*code).to_owned(), *places).is_some() {
                return Err(PaymentTermsError::Currency);
            }
        }
        Ok(Self(map))
    }

    /// The decimal places the backend counts `currency` in, if it takes it.
    #[must_use]
    pub fn exponent(&self, currency: &str) -> Option<u32> {
        self.0.get(currency).copied()
    }
}

/// Whether a ticket must be confirmed in the browser's own payment dialog.
/// Fixed when the ticket is registered ([`crate::TicketSpec::payment`]); see
/// the module documentation for what each choice costs.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum PaymentPolicy {
    /// The standard ceremony is accepted, and so is a payment confirmation
    /// that shows the terms the caller built for the ticket. The page may
    /// fall back to the standard ceremony where the browser has no dialog.
    #[default]
    NotRequired,
    /// Only a payment confirmation that shows the ticket's own terms is
    /// accepted. The terms are read from the ticket's arguments when it is
    /// registered, and a registration whose terms cannot be read is refused.
    Required {
        /// Which arguments state the payment.
        members: PaymentMembers,
        /// The instrument the dialog names.
        instrument: PaymentInstrument,
    },
}

/// Why a ticket's arguments do not give payment terms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PaymentTermsError {
    /// The payee is missing, is not a string, or is not a plain name of at
    /// most [`MAX_PAYEE_NAME_CHARS`] characters.
    #[error("the payee is missing or is not a name that can be shown")]
    Payee,
    /// The currency is missing, is not three capital letters, or is not one
    /// the tool's list of currencies has.
    #[error("the currency is missing, is not a three-letter code, or is not one the tool takes")]
    Currency,
    /// The amount is missing, negative, not exact, or not counted as stated.
    #[error("the amount is missing or is not an exact amount of zero or more")]
    Amount,
    /// The instrument's name or icon is not one that can be passed.
    #[error("the instrument's name or icon cannot be passed to a payment request")]
    Instrument,
}

/// The payee, the amount and the instrument a payment confirmation must show:
/// what the ticket says, against which the signed client data is compared
/// (`APR-070`).
///
/// Terms can be made only from the arguments of one request and carry that
/// request's `H`, so terms read from one ticket cannot be paired with another
/// ticket's page or ceremony without being refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentTerms {
    h: Sha256Digest,
    payee_name: String,
    currency: String,
    amount: PaymentAmount,
    instrument: PaymentInstrument,
}

impl PaymentTerms {
    /// Terms from their parts, for the request whose digest is `h`.
    fn new(
        h: Sha256Digest,
        payee_name: &str,
        currency: &str,
        amount: PaymentAmount,
        instrument: PaymentInstrument,
    ) -> Result<Self, PaymentTermsError> {
        if !is_plain_name(payee_name, MAX_PAYEE_NAME_CHARS) {
            return Err(PaymentTermsError::Payee);
        }
        if !is_currency_code(currency) {
            return Err(PaymentTermsError::Currency);
        }
        Ok(Self {
            h,
            payee_name: payee_name.to_owned(),
            currency: currency.to_owned(),
            amount,
            instrument,
        })
    }

    /// Reads the terms out of the arguments the ticket holds, which are the
    /// arguments `H` binds. Nothing here comes from the signing page.
    ///
    /// # Errors
    /// [`PaymentTermsError`] when a named member is missing or is not what
    /// `members` says it is, when the payee is not a plain name (see the
    /// module documentation), and when the currency is not one the amount
    /// member's list takes. For a ticket registered with
    /// [`PaymentPolicy::NotRequired`], a payment that cannot be read gets no
    /// payment confirmation and the standard ceremony runs; with
    /// [`PaymentPolicy::Required`] the same condition refuses the
    /// registration.
    pub fn from_ticket(
        ticket: &Ticket,
        members: &PaymentMembers,
        instrument: PaymentInstrument,
    ) -> Result<Self, PaymentTermsError> {
        Self::from_subject(ticket.subject(), ticket.h(), members, instrument)
    }

    /// The same, from the subject whose digest is `h`; used by registration,
    /// where there is no ticket yet.
    pub(crate) fn from_subject(
        subject: &ApprovalSubject,
        h: &Sha256Digest,
        members: &PaymentMembers,
        instrument: PaymentInstrument,
    ) -> Result<Self, PaymentTermsError> {
        // A member an object does not have is `None`, and so is any member of
        // a value that is not an object.
        let arguments = &subject.arguments;
        let text = |name: &str| arguments.get(name).and_then(Value::as_str);
        let payee = text(&members.payee).ok_or(PaymentTermsError::Payee)?;
        let currency = text(&members.currency).ok_or(PaymentTermsError::Currency)?;
        let amount = match &members.amount {
            AmountMember::Decimal { member } => {
                arguments.get(member).and_then(PaymentAmount::from_value)
            }
            AmountMember::MinorUnits { member, exponents } => {
                let places = exponents
                    .exponent(currency)
                    .ok_or(PaymentTermsError::Currency)?;
                arguments
                    .get(member)
                    .and_then(whole_number)
                    .and_then(|minor| PaymentAmount::from_minor_units(minor, places))
            }
        }
        .ok_or(PaymentTermsError::Amount)?;
        Self::new(*h, payee, currency, amount, instrument)
    }

    /// The digest `H` of the request these terms were read from.
    #[must_use]
    pub const fn h(&self) -> &Sha256Digest {
        &self.h
    }

    /// The payee's name.
    #[must_use]
    pub fn payee_name(&self) -> &str {
        &self.payee_name
    }

    /// The three-letter currency code.
    #[must_use]
    pub fn currency(&self) -> &str {
        &self.currency
    }

    /// The amount.
    #[must_use]
    pub const fn amount(&self) -> PaymentAmount {
        self.amount
    }

    /// The instrument the dialog names.
    #[must_use]
    pub const fn instrument(&self) -> &PaymentInstrument {
        &self.instrument
    }

    /// Compares the `payment` member of signed client data with these terms.
    fn check(&self, rp: &RelyingParty, client_data: &Object) -> Result<(), AssertionError> {
        let Some(Value::Object(payment)) = client_data.get(wire::PAYMENT) else {
            return Err(AssertionError::PaymentData(
                "no payment member, or it is not an object",
            ));
        };

        if text(payment, wire::RP_ID) != Some(rp.rp_id())
            || text(payment, wire::TOP_ORIGIN) != Some(rp.origin())
        {
            return Err(AssertionError::PaymentRelyingPartyMismatch);
        }
        // A payee origin is a second line of payee text in the dialog. This
        // deployment passes none, so one that is present was put there by a
        // page that is not ours.
        if text(payment, wire::PAYEE_NAME) != Some(self.payee_name.as_str())
            || payment.contains_key(wire::PAYEE_ORIGIN)
        {
            return Err(AssertionError::PayeeMismatch);
        }

        let Some(Value::Object(total)) = payment.get(wire::TOTAL) else {
            return Err(AssertionError::PaymentData(
                "no total, or it is not an object",
            ));
        };
        let shown = text(total, wire::VALUE)
            .and_then(PaymentAmount::parse)
            .ok_or(AssertionError::PaymentData(
                "the total's value is not a decimal amount",
            ))?;
        if text(total, wire::CURRENCY) != Some(self.currency.as_str()) || shown != self.amount {
            return Err(AssertionError::AmountMismatch);
        }

        let Some(Value::Object(instrument)) = payment.get(wire::INSTRUMENT) else {
            return Err(AssertionError::PaymentData(
                "no instrument, or it is not an object",
            ));
        };
        if text(instrument, wire::DISPLAY_NAME) != Some(self.instrument.display_name())
            || text(instrument, wire::ICON) != Some(self.instrument.icon())
        {
            return Err(AssertionError::InstrumentMismatch);
        }

        match payment.get(wire::LOGOS) {
            None => Ok(()),
            Some(Value::Array(logos)) if logos.is_empty() => Ok(()),
            Some(_) => Err(AssertionError::PaymentData(
                "logos are present and this deployment passes none",
            )),
        }
    }
}

/// Verifies a payment confirmation: a response whose signed client data says
/// what the browser's own dialog showed (`APR-069`), and whose payee, amount
/// and instrument are the ones in `terms` (`APR-070`).
///
/// Build `terms` with [`PaymentTerms::from_ticket`] from the ticket the
/// ceremony is for, or take them from that ticket if it was registered with
/// [`PaymentPolicy::Required`] ([`Ticket::required_payment_terms`]). The
/// result is recorded with [`Ticket::record_assertion`] like any other, with
/// the ticket's code where its mode needs one.
///
/// # Errors
/// [`AssertionError::PaymentTermsForAnotherRequest`] when `terms` were read
/// from a request whose `H` is not the ceremony's, before anything else is
/// checked. Then every [`AssertionError`] of
/// [`verify_assertion`](crate::verify_assertion),
/// with [`AssertionError::WrongCeremonyType`] for client data that is not a
/// payment confirmation, and after the signature has verified:
/// [`AssertionError::PaymentData`], [`AssertionError::PaymentRelyingPartyMismatch`],
/// [`AssertionError::PayeeMismatch`], [`AssertionError::AmountMismatch`] and
/// [`AssertionError::InstrumentMismatch`].
pub fn verify_payment_assertion(
    rp: &RelyingParty,
    approver: &ApproverEntry,
    credential: &Credential,
    stored_sign_count: u32,
    ceremony: &Ceremony<'_>,
    terms: &PaymentTerms,
    response: &AssertionResponse<'_>,
) -> Result<VerifiedAssertion, AssertionError> {
    // Terms and ceremony arrive as separate arguments, so nothing but this
    // comparison says they are for one request. A mismatch is a mistake in
    // the caller, not something a response can cause, so it comes first.
    if terms.h != *ceremony.h {
        return Err(AssertionError::PaymentTermsForAnotherRequest);
    }
    verify_signed(
        rp,
        approver,
        credential,
        stored_sign_count,
        ceremony,
        response,
        wire::CEREMONY_TYPE,
        |client_data| terms.check(rp, client_data).map(|()| Some(terms.clone())),
    )
}

/// The string member `name` of `object`, if it has one.
fn text<'a>(object: &'a Object, name: &str) -> Option<&'a str> {
    object.get(name).and_then(Value::as_str)
}

/// Whether `text` is three capital ASCII letters.
fn is_currency_code(text: &str) -> bool {
    text.len() == 3 && text.bytes().all(|b| b.is_ascii_uppercase())
}

/// Whether `text` is a plain name: at most `max_chars` characters, each a
/// printable ASCII character or a letter of the Latin-1 Supplement or Latin
/// Extended-A block, with single spaces (U+0020) between words and none at
/// either end. Nothing else passes: not a blank or invisible character, not a
/// joiner, a combining mark or a character of any other script, so two names
/// that differ in what is signed cannot be made to look the same by one of
/// those. The profile is a positive list on purpose: a deny list is one
/// forgotten code point from accepting a blank payee.
fn is_plain_name(text: &str, max_chars: usize) -> bool {
    let mut chars = 0_usize;
    let mut after_space = true;
    for c in text.chars() {
        chars = chars.saturating_add(1);
        if chars > max_chars {
            return false;
        }
        if c == ' ' {
            if after_space {
                return false;
            }
            after_space = true;
        } else if is_plain_char(c) {
            after_space = false;
        } else {
            return false;
        }
    }
    // Empty text ends "after a space", which is also how a trailing space ends.
    !after_space
}

/// A character a plain name may hold apart from the space.
fn is_plain_char(c: char) -> bool {
    c.is_ascii_graphic() || (('\u{00C0}'..='\u{017F}').contains(&c) && c.is_alphabetic())
}

/// A JSON number that is a whole number of zero or more.
fn whole_number(value: &Value) -> Option<u64> {
    let Value::Number(number) = value else {
        return None;
    };
    let exact = Decimal4::from_number(number).ok()?;
    let units = u64::try_from(exact.ten_thousandths()).ok()?;
    (units.checked_rem(UNITS_PER_ONE) == Some(0))
        .then(|| units.checked_div(UNITS_PER_ONE))
        .flatten()
}
