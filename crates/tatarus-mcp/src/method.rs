//! The method allowlist.
//!
//! This release mediates tools. Every method not listed here, and every
//! extension method, is refused with `Reason::UnsupportedOperation`. That
//! includes resources, prompts, sampling, roots, elicitation started by a tool
//! server, logging, completion and tasks.
//!
//! The modern list has `server/discover` besides the two tools methods. The
//! specification of revision 2026-07-28 says that servers "MUST implement"
//! it (`server/discover`, "Discovery"), and the gateway is the server a
//! modern client talks to, so a client that opens with it must get an answer.
//! The gateway answers it itself ([`crate::discover_reply`]) and never
//! forwards it. The modern list has no `ping` (removed in that revision) and
//! no client notifications (the revision defines none for HTTP).

use crate::revision::Era;

/// A method this crate mediates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Method {
    /// `initialize` (legacy).
    Initialize,
    /// `notifications/initialized` (legacy).
    Initialized,
    /// `notifications/cancelled` (legacy).
    Cancelled,
    /// `ping` (legacy).
    Ping,
    /// `server/discover` (modern).
    ServerDiscover,
    /// `tools/list`.
    ToolsList,
    /// `tools/call`.
    ToolsCall,
}

impl Method {
    /// The methods of a legacy session.
    pub const LEGACY: [Self; 6] = [
        Self::Initialize,
        Self::Initialized,
        Self::Cancelled,
        Self::Ping,
        Self::ToolsList,
        Self::ToolsCall,
    ];

    /// The methods of a modern request.
    pub const MODERN: [Self; 3] = [Self::ServerDiscover, Self::ToolsList, Self::ToolsCall];

    /// The wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Initialize => "initialize",
            Self::Initialized => "notifications/initialized",
            Self::Cancelled => "notifications/cancelled",
            Self::Ping => "ping",
            Self::ServerDiscover => "server/discover",
            Self::ToolsList => "tools/list",
            Self::ToolsCall => "tools/call",
        }
    }

    /// Whether the method is a notification, which has no `id` and no reply.
    #[must_use]
    pub const fn is_notification(self) -> bool {
        match self {
            Self::Initialized | Self::Cancelled => true,
            Self::Initialize
            | Self::Ping
            | Self::ServerDiscover
            | Self::ToolsList
            | Self::ToolsCall => false,
        }
    }

    /// Looks a method name up in the allowlist of an era. The comparison is
    /// exact and case-sensitive.
    #[must_use]
    pub fn parse(era: Era, name: &str) -> Option<Self> {
        let list: &[Self] = match era {
            Era::Legacy => &Self::LEGACY,
            Era::Modern => &Self::MODERN,
        };
        list.iter().copied().find(|method| method.as_str() == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_era_accepts_exactly_its_own_list() {
        for method in Method::LEGACY {
            assert_eq!(Method::parse(Era::Legacy, method.as_str()), Some(method));
        }
        for method in Method::MODERN {
            assert_eq!(Method::parse(Era::Modern, method.as_str()), Some(method));
        }
        assert_eq!(Method::parse(Era::Modern, "ping"), None);
        assert_eq!(Method::parse(Era::Modern, "initialize"), None);
        assert_eq!(Method::parse(Era::Modern, "notifications/cancelled"), None);
        assert_eq!(Method::parse(Era::Legacy, "server/discover"), None);
    }

    #[test]
    fn nothing_outside_the_tools_surface_is_listed() {
        for name in [
            "resources/list",
            "resources/read",
            "resources/templates/list",
            "resources/subscribe",
            "prompts/list",
            "prompts/get",
            "sampling/createMessage",
            "roots/list",
            "elicitation/create",
            "logging/setLevel",
            "completion/complete",
            "tasks/get",
            "tasks/result",
            "subscriptions/listen",
            "events/poll",
            "notifications/message",
            "Tools/Call",
            "tools/call ",
            "",
        ] {
            assert_eq!(Method::parse(Era::Legacy, name), None, "{name:?}");
            assert_eq!(Method::parse(Era::Modern, name), None, "{name:?}");
        }
    }

    #[test]
    fn only_two_methods_are_notifications() {
        let notifications: Vec<_> = Method::LEGACY
            .into_iter()
            .filter(|method| method.is_notification())
            .collect();
        assert_eq!(notifications, [Method::Initialized, Method::Cancelled]);
    }
}
