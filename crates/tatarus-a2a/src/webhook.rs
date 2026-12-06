//! The rules for push notifications: off by default, a known webhook only,
//! and every delivery decided again as a send to an external sink.
//!
//! A push-notification registration asks an agent to call a URL the client
//! chose each time a task changes. Left alone that is a server-side request
//! forgery primitive and an exfiltration channel handed to a caller, which is
//! why the feature is off by default (MED-128, THR-162), why an enabled one
//! accepts only a webhook the Registry knows (MED-129), and why a delivery is
//! an action of its own, in the class of external sinks (MED-130, THR-163),
//! that is authorised again at the moment it is sent (MED-131).
//!
//! This module decides the first two and describes the third. It makes no
//! request and keeps no clock. The caller that sends a delivery:
//!
//! 1. calls [`PushPolicy::delivery`] with the stored registration, which
//!    checks the policy as it stands now, so that turning the feature off or
//!    removing the webhook from the Registry stops deliveries that were
//!    registered before;
//! 2. gives [`Delivery::action_class`] and [`Delivery::destination`] to the
//!    policy engine, which decides it like any other call to an external
//!    sink, with the taint and the sensitive data of the task's tree;
//! 3. resolves the destination through the egress guard, which refuses an
//!    address that is not a public one, and connects to what it returned.
//!
//! # What "matches the Registry" means here
//!
//! The specification does not say what the Registry records for the match
//! (MED-Q20). This module takes the narrowest reading that can be defended:
//! the Registry holds complete webhook URLs in their canonical form, and a
//! registration matches when its URL is one of them, byte for byte. There is
//! no pattern, no prefix and no "same host": a URL the Registry has not
//! recorded is not one a caller may use, whatever it shares with one that is.
//! A deployment that wants a broader match makes it by recording each URL it
//! means; widening the rule here would be a decision for the specification
//! to make.

use std::collections::BTreeSet;

use tatarus_core::{ActionClass, ResourceUri};

use crate::push::PushRegistration;
use crate::request::Request;

/// Why a push-notification request, or a delivery, was refused. The messages
/// are fixed: the URL is the caller's text and is not repeated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PushRefusal {
    /// Push notifications are not enabled on this route (MED-128).
    #[error("push notifications are not enabled")]
    Disabled,
    /// The webhook is not one the Registry knows (MED-129).
    #[error("the webhook is not registered")]
    NotRegistered,
}

/// The webhook URLs the Registry has recorded.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WebhookRegistry {
    urls: BTreeSet<ResourceUri>,
}

impl WebhookRegistry {
    /// A registry with no webhook.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            urls: BTreeSet::new(),
        }
    }

    /// Records a webhook URL. Returns whether it was new.
    pub fn record(&mut self, url: ResourceUri) -> bool {
        self.urls.insert(url)
    }

    /// Removes a webhook URL. Returns whether it was there.
    pub fn remove(&mut self, url: &ResourceUri) -> bool {
        self.urls.remove(url)
    }

    /// Whether the URL is recorded, exactly.
    #[must_use]
    pub fn contains(&self, url: &ResourceUri) -> bool {
        self.urls.contains(url)
    }

    /// How many webhook URLs are recorded.
    #[must_use]
    pub fn len(&self) -> usize {
        self.urls.len()
    }

    /// Whether no webhook URL is recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.urls.is_empty()
    }
}

impl FromIterator<ResourceUri> for WebhookRegistry {
    fn from_iter<T: IntoIterator<Item = ResourceUri>>(iter: T) -> Self {
        Self {
            urls: iter.into_iter().collect(),
        }
    }
}

/// Whether, and for which webhooks, push notifications are allowed on a
/// route. The default is off.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum PushPolicy {
    /// Push notifications are off: no configuration operation is served, no
    /// registration is accepted and no delivery is made (MED-128).
    #[default]
    Disabled,
    /// Push notifications are on, for the webhooks the Registry holds
    /// (MED-129).
    Enabled(WebhookRegistry),
}

impl PushPolicy {
    /// Decides whether a request may go on, as far as push notifications are
    /// concerned.
    ///
    /// * With the feature off, every operation that registers, reads, lists or
    ///   removes a webhook is refused, and so is any request that carries a
    ///   registration, such as a send with a push configuration. A refusal is
    ///   the same whatever the URL is, so it tells a caller nothing about the
    ///   webhooks that exist.
    /// * With the feature on, a request that carries a registration is
    ///   accepted only for a URL the Registry holds. Reading, listing and
    ///   removing registrations carry no URL and are left to the ownership
    ///   and authorisation rules that apply to every operation on a task.
    ///
    /// # Errors
    /// [`PushRefusal`].
    pub fn admit(&self, request: &Request) -> Result<(), PushRefusal> {
        match self {
            Self::Disabled => {
                if request.operation().is_push_configuration()
                    || request.push_registration().is_some()
                {
                    Err(PushRefusal::Disabled)
                } else {
                    Ok(())
                }
            }
            Self::Enabled(registry) => match request.push_registration() {
                Some(registration) if !registry.contains(registration.url()) => {
                    Err(PushRefusal::NotRegistered)
                }
                Some(_) | None => Ok(()),
            },
        }
    }

    /// Describes one delivery of a stored registration, after checking the
    /// policy as it stands now (MED-131).
    ///
    /// A registration is checked again here because what allowed it can have
    /// changed since: the feature can have been turned off, and the webhook
    /// can have left the Registry.
    ///
    /// # Errors
    /// [`PushRefusal`].
    pub fn delivery(&self, registration: &PushRegistration) -> Result<Delivery, PushRefusal> {
        match self {
            Self::Disabled => Err(PushRefusal::Disabled),
            Self::Enabled(registry) if registry.contains(registration.url()) => Ok(Delivery {
                destination: registration.url().clone(),
            }),
            Self::Enabled(_) => Err(PushRefusal::NotRegistered),
        }
    }
}

/// One delivery of a push notification, as the policy engine is to decide it.
///
/// It names the destination and the class of the action and nothing else: the
/// registration's token and credentials are not here, so a decision record
/// built from a delivery holds none of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivery {
    destination: ResourceUri,
}

impl Delivery {
    /// The class of the action: every delivery sends data out, so it is an
    /// external sink (MED-130, THR-163), whatever the agent calls it.
    #[must_use]
    pub const fn action_class(&self) -> ActionClass {
        ActionClass::ExternalSink
    }

    /// The webhook URL the delivery goes to.
    #[must_use]
    pub const fn destination(&self) -> &ResourceUri {
        &self.destination
    }
}
