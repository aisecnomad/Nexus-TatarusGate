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
//!    each ends in [`protect::Outcome::Refuse`]. The only way to get
//!    *checked* content out is [`protect::Outcome::Forward`], from
//!    [`protect::Protector::protect_request`] or
//!    [`protect::Protector::protect_answer`]. The functions the pipeline is
//!    built from ([`cut::cut_text`], [`decide::decide`], [`locate::locate`],
//!    [`profile::plan_profiles`], [`destination::Boundary::of`]) are public
//!    so that each can be tested and read alone; a caller that uses them
//!    directly does not get the check after the cut, and
//!    [`protect::Forward::into_content`] hands out owned content, which is
//!    the caller's to send and no longer something this crate watches.
//! 3. **No value, no digest of a value, no length of a value in anything
//!    that is returned or printed.** A placeholder depends on the kind of
//!    value and on nothing else; a report holds counts; no `Debug` output
//!    holds content.
//! 4. **No input or output of its own.** No network, file, process, clock or
//!    environment is used by this crate. The one hook is the named-entity
//!    engine, which is the caller's code: it is shown text that this crate
//!    has decided it may see (never a credential, see below), and nothing
//!    stops that code from doing I/O. Keep it local to the deployment,
//!    because the text it is shown holds the personal data that is on its way
//!    to be cut. A credential that is found is never used for anything
//!    (`DAT-039`): the only things done with its bytes are comparing them
//!    against rules, replacing them and overwriting them.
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
//! - **`DAT-Q5`, a second part: where the profile runs by default.** `DAT-009`
//!   and `DAT-010` are read literally: by default the named-entity profile
//!   runs toward external destinations and for memory writes. An unapproved
//!   model route, a tier 2 or 3 destination reached through an internal
//!   tool, and an unapproved tool do not get it unless the route's setting
//!   is `On`; the pattern profile runs everywhere. A name sent to one of
//!   those therefore goes on, redacted only if the pattern profile finds it.
//!   `DAT-015` lists those crossings for the action, and reading it as a
//!   reason to run the profile there too is the maintainer's to decide.
//! - **A credential bound for an internal tool in an approved domain.**
//!   `DAT-034` lists "an external destination, a model provider or a memory
//!   store"; `PRIN-115` says content in which a secret is detected "is
//!   stopped and is not passed on". This crate follows the second and blocks
//!   it too. The cost is a request that really does carry a credential to an
//!   internal tool; the specification's design keeps credentials with a
//!   broker that attaches them at the tool, so such a request is itself the
//!   thing to look at. `DAT-Q6` leaves the internal-tool case unspecified, so
//!   this is a reading and not a quotation.
//! - **A memory write.** `DAT-017` is read without the exception the memory
//!   section allows ("a route may store the original instead"): that option
//!   belongs to the memory guard, which must check the store's domain first
//!   and does not exist yet. The specification's prose on memory (about
//!   "store the original instead") is therefore not offered here.
//! - **Exhaustive enums.** The enums that a caller matches on
//!   ([`protect::Cause`], [`destination::Target`], [`setting::Setting`]'s
//!   actions) are not `#[non_exhaustive]`, on purpose: a new cause or target
//!   should be a compile error in the caller, not an arm the caller never
//!   wrote falling through to a default. The crate is not yet a published
//!   interface, and `tatarus_core::Reason`, which is what leaves the process,
//!   is `#[non_exhaustive]`.
//! - **A named-entity engine and a credential.** A request in which a
//!   credential is found is refused for it and the engine is not asked. An
//!   answer is shown to the engine with each credential overwritten by `*`
//!   bytes of the same length, so that the engine never holds one and the
//!   spans it returns still fit the text; if a scanner sees a credential the
//!   locator cannot place, the answer is refused without the engine being
//!   asked. The check after the cut is made on content the engine's spans
//!   were applied to, as for any other value.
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
//! - An unquoted value after `name=` is cut to the next space or quote, past
//!   `;`, `,` and `&` and the like, unless what follows one of them is a
//!   setting of its own (`;Encrypt=true`). Passwords hold delimiters, and a
//!   cut that stopped at the first left the rest of the password.
//! - In a JSON object the name and the value are two strings. A member whose
//!   name ends in a secret word, or whose name is the value of a `name`,
//!   `key`, `variable`, `var` or `field` member beside a `value` or `val`
//!   one, is read as `name = value`; an array inherits the name of the member
//!   that holds it. A name and a value that are further apart than that (in
//!   two members that are not siblings, or two array items) are not paired.
//! - A distinctive vendor prefix, an `AKIA` key, a JWT or the word `Bearer`
//!   is found with a character glued in front of it (or behind it), and what
//!   is glued is left. A short generic prefix (`sk-`) keeps its boundary,
//!   because it ends ordinary words. The price is an identifier that holds
//!   `AKIA` and sixteen more upper-case letters or digits being read as a key.
//! - An address is cut together with the specials of RFC 5322 that precede its
//!   `@` (`=`, `&`, `'`, ...), and with letters of any script that follow the
//!   top-level domain; it is cut without a `/` path in front of it, a
//!   leading quote or what follows a digit, a hyphen or punctuation.
//! - Not closed, from the independent review: separators that neither the
//!   locator nor the scanners of `tatarus-inspection` read inside a card or
//!   an IBAN (U+1680, U+2028, U+2029, some unassigned code points) pass the
//!   value whole, and so does a card split across array items or members,
//!   so the fix for the second is the scanners' normalisation and a cross-leaf
//!   join; a run of 20 or more JSON numbers separated by commas reads as a
//!   card to the scanners and is refused at a boundary, because the locator
//!   cannot cut separate numbers as one; a named-entity engine that returns
//!   very many wide spans costs a push per span per text it covers before the
//!   findings limit is checked.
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
//! - `Destination`'s fields are public, so a caller can write
//!   `domain_approved: true` for a destination it has not checked. The
//!   facts are the Registry's and the routing matrix's to supply; build the
//!   value from one verified lookup and nowhere else.
//! - A fact the library cannot make up for: a name in text that goes to an
//!   unapproved model route is not looked for by default (above), and a
//!   number that is not a card (an IBAN or an identifier written as a JSON
//!   number) is not placed.
//!
//! A route whose named-entity setting is left at its default (what
//! [`profile::NamedEntitySetting::Default`] and `Route::new` give), toward
//! an external destination or a memory write, refuses every message while no
//! engine is supplied. `Off` is how a deployment says it has none, and the
//! price of saying so is that names and addresses are then not looked for on
//! the crossings: the report says so (`report().plan().named_entity()` and
//! `named_entity_ran()`), and the pattern profile still runs. An unapproved
//! model route or tool is a boundary for the action and not an external
//! destination, so the default profile plan does not run the named-entity
//! profile there.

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
