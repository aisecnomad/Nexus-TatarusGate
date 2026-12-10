//! What Nexus TatarusGate does with personal data and credentials at gates 6
//! and 8: the default action by boundary, secrets blocked on a request and
//! cut out of an answer, the cut itself, and the check that nothing of what
//! was cut is left.
//!
//! The scanners of `tatarus-inspection` say whether content holds personal
//! data or a credential. They do not say where, and they do not act. This
//! crate is what acts on their word and its own: it takes content and the
//! facts about where the content is going, and returns either the content to
//! send on or a refusal.
//!
//! | Module | What it holds | Requirements |
//! |---|---|---|
//! | [`destination`] | Where content is going and which boundary that is | `DAT-012`, `DAT-013`, `DAT-015`, `SUP-065` |
//! | [`setting`] | A route's two actions, which cannot let personal data cross a boundary in clear | `DAT-016`, `DAT-017`, `PRIN-111`, `PRIN-114` |
//! | [`profile`] | Which detection profiles run on a message, and the seat for a named-entity engine | `DAT-004`, `DAT-009`, `DAT-010` |
//! | [`decide`] | From what was found and where it is going to what is done | `DAT-012`..`DAT-017`, `DAT-034`..`DAT-036`, `LIFE-062`, `RMP-085` |
//! | [`locate`] | Where the values are in a piece of text: the pattern profile and the credential rules | `DAT-004`, `DAT-034`..`DAT-038` |
//! | [`cut`] | Taking them out: fixed placeholders, JSON walking | `DAT-015`, `DAT-035`, `DAT-036` |
//! | [`verify`] | The scanners, asked whether anything is left | `DAT-017`, `DAT-034` |
//! | [`limits`] | How much content is looked at | |
//! | [`protect`] | The pipeline that puts the above together | all of the above, `DAT-014`, `DAT-037` |
//!
//! # The defaults
//!
//! | Where the content is going | Personal data | A credential, in a request | A credential, in an answer |
//! |---|---|---|---|
//! | An internal tool in an approved domain, tier 0 or 1 | `label_and_taint` | **blocked** | cut out |
//! | A model route inside an approved domain | `label_and_taint` | **blocked** | cut out |
//! | An external model route, external egress, a tier 2 or 3 destination, a memory write, an unapproved domain | `redact` in Core, `block` in Enterprise | **blocked** | cut out |
//!
//! A route may choose `redact` or `block` for the first row of the personal
//! data column. No setting can let personal data across a boundary in clear:
//! the type that holds the second action has no variant for it.
//!
//! # What this crate keeps
//!
//! 1. **Nothing leaves that was cut and found again.** After a cut the
//!    scanners and the locator are run on what is left, and a message in
//!    which either still sees a value of a class that was to be cut is
//!    refused. A value the locator cannot place but a scanner sees is
//!    therefore not passed on.
//! 2. **Every failure is a refusal.** Content over a limit, an engine that
//!    gives no answer, a span that cannot be trusted, a scanner that errs:
//!    each ends in [`protect::Outcome::Refuse`]. The only way to get content
//!    out is [`protect::Outcome::Forward`].
//! 3. **No value, no digest of a value, no length of a value in anything
//!    that is returned or printed.** A placeholder depends on the kind of
//!    value and on nothing else; a report holds counts; no `Debug` output
//!    holds content.
//! 4. **No input or output of its own.** No network, file, process, clock or
//!    environment. A credential that is found is never used for anything
//!    (`DAT-039`): the only things done with its bytes are comparing them
//!    against rules and replacing them.
//! 5. **Restrict only.** The taint a message raises is returned, never
//!    cleared; no setting weakens a rule of the specification's tables.
//!
//! # Readings where the specification is open
//!
//! - **`DAT-Q2` (what chooses between "tokenise" and "block").** Nothing
//!   tokenises here, so Enterprise's default is *block*.
//! - **`DAT-Q4` (how a domain counts as approved before the
//!   processing-domain matrix ships).** [`destination::Destination`] takes a
//!   plain yes or no from signed configuration. An internal destination in a
//!   domain that is not recorded as approved is a boundary.
//! - **`DAT-Q5` (the setting through which policy asks for the named-entity
//!   profile).** One value per route, [`profile::NamedEntitySetting`].
//! - **`DAT-Q6` (what "model provider" covers).** It makes no difference
//!   here: a credential in a request is blocked for every destination, so
//!   the scope of the phrase does not narrow the rule. The status code of a
//!   block is the caller's: this crate returns a [`tatarus_core::Reason`].
//! - **A credential bound for an internal tool in an approved domain.**
//!   `DAT-034` lists "an external destination, a model provider or a memory
//!   store"; `PRIN-115` says content in which a secret is detected "is
//!   stopped and is not passed on". This crate follows the second and blocks
//!   it too. The cost is a request that really does carry a credential to an
//!   internal tool; the specification's design keeps credentials with a
//!   broker that attaches them at the tool, so such a request is itself the
//!   thing to look at.
//! - **A memory write.** `DAT-017` is read without the exception the memory
//!   section allows ("a route may store the original instead"): that option
//!   belongs to the memory guard, which must check the store's domain first
//!   and does not exist yet.
//!
//! # What this crate does not do
//!
//! - It is a library that nothing calls. No gate invokes it, no Engine holds
//!   a [`protect::Protector`], and no receipt, taint record or page is
//!   written by anyone.
//! - It runs no named-entity model. Names and addresses are found only by an
//!   engine the deployment supplies through [`profile::NamedEntityProfile`];
//!   none is supplied here.
//! - It does not tokenise (`DAT-016`'s other option).
//! - It does not find values that are encoded (base64, hexadecimal,
//!   reversed), written with characters the rules do not skip, or split
//!   across fields or messages. Some of these a scanner sees and so block;
//!   the others nothing here sees.
//! - Its credential rules (`locate`) are a short list of formats and two
//!   generic rules (a bearer token, a high-entropy value assigned to a name
//!   like `password`). A credential in a format that is not listed and has no
//!   such name around it is found only if a scanner finds it.
//! - The scanners' own gaps are theirs. `locate` closes some of them for the
//!   cut (a private key's body, a connection string's password, the entropy
//!   rule of `DAT-038`) but a request is blocked on them only through this
//!   crate, and the fast-path service does not run them.
//! - No latency is measured. The cost of a call is linear in the content up
//!   to the limits, plus two scans of it by the scanners.
//!
//! # Known limits of the rules
//!
//! Where a rule reads less than the content holds, the value is not found,
//! and unless a scanner finds it the message goes on with it in:
//!
//! - A password shorter than eight bytes, or of eight bytes or more with at
//!   most two kinds of characters and low entropy (`aaaaaaaa11`), is not found
//!   by the rule for assigned values.
//! - A password that is one word wrapped in `[]`, `{}`, `<>` or `()`, or that
//!   is written as a path, is read as a reference to a secret and is not
//!   found. A value with a space in it, or one that runs over a line break, is
//!   not read as a whole.
//! - A value is assigned to a secret only under a name that ends in one of
//!   fifteen words (`password`, `api_key`, `refresh_token` and the like). A
//!   bare `token` is not one of them: it names cursors as often as
//!   credentials.
//!
//! Where a rule and a scanner read the same text differently, the result is a
//! refusal or more cut than needed, and never a value passed on:
//!
//! - Two card numbers written together as one run of digits are read as one
//!   run. The locator cuts the first card in it, the check after the cut
//!   finds the second, and the message is refused.
//! - An IBAN-shaped string of a country the checker does not know is read at
//!   any length from 15 to 34 characters, with spaces, hyphens and tabs between
//!   the groups, because the scanners read it so. One of that shape that
//!   passes the mod-97 check by chance is cut as an IBAN.
//! - A value that a scanner sees and the locator cannot place (a card number
//!   with a zero-width character inside it) refuses the message.
//!
//! A route whose named-entity setting is left at its default, toward an
//! external destination or a memory write, refuses every message while no
//! engine is supplied: `Off` is how a deployment says it has none. An
//! unapproved model route or tool is a boundary for the action and not an
//! external destination, so the default profile plan does not run the
//! named-entity profile there.

pub mod cut;
pub mod decide;
pub mod destination;
mod entropy;
pub mod limits;
pub mod locate;
pub mod profile;
pub mod protect;
pub mod setting;
pub mod verify;
