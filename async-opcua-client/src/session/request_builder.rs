use std::{future::Future, time::Duration};

use opcua_types::{DateTime, DiagnosticBits, Error, IntegerId, NodeId, RequestHeader, StatusCode};

use crate::AsyncSecureChannel;

use super::Session;

/// Trait for a type that can be sent as an OPC-UA request.
pub trait UARequest {
    /// Response message type.
    type Out;

    /// Send the message and wait for a response.
    fn send<'a>(
        self,
        channel: &'a AsyncSecureChannel,
    ) -> impl Future<Output = Result<Self::Out, Error>> + Send + 'a
    where
        Self: 'a;
}

#[derive(Debug, Clone)]
pub(crate) struct RequestHeaderBuilder {
    pub(crate) header: RequestHeader,
    pub(crate) timeout: Duration,
    pub(crate) session_id: u32,
    pub(crate) pinned_session_id: Option<u32>,
}

impl RequestHeaderBuilder {
    /// Create a new request header builder from a session.
    /// This will use the session's authentication token and timeout.
    pub(super) fn new_from_session(session: &Session) -> Self {
        // `Session::reset` clears the authentication token before it moves to a new session ID,
        // and a new token is only set after that. Reading the ID on both sides of the token
        // therefore guarantees the header carries no token but that of `session_id`, or none.
        let (header, session_id) = loop {
            let session_id = session.session_id();
            let header = session.make_request_header();
            if session.session_id() == session_id {
                break (header, session_id);
            }
        };
        Self {
            header,
            timeout: session.request_timeout,
            session_id,
            pinned_session_id: None,
        }
    }

    /// Create a new request header builder for a request without an associated session object.
    /// This makes it possible to manually implement OPC-UA clients without relying on the
    /// session event loop for automatic connect/reconnect/keep-alive.
    pub(super) fn new(
        session_id: u32,
        timeout: Duration,
        auth_token: NodeId,
        request_handle: IntegerId,
    ) -> Self {
        Self {
            header: RequestHeader {
                authentication_token: auth_token,
                timestamp: DateTime::now(),
                request_handle,
                return_diagnostics: DiagnosticBits::empty(),
                timeout_hint: timeout.as_millis().min(u32::MAX as u128) as u32,
                ..Default::default()
            },
            timeout,
            session_id,
            pinned_session_id: None,
        }
    }

    /// Refuse the request if it is pinned to a session other than the one its header was made for.
    pub(crate) fn check_pinned_session(&self) -> Result<(), Error> {
        match self.pinned_session_id {
            Some(pinned) if pinned != self.session_id => Err(Error::new(
                StatusCode::BadSessionIdInvalid,
                format!(
                    "Request is pinned to session {pinned}, but the session is now {}",
                    self.session_id
                ),
            )),
            _ => Ok(()),
        }
    }
}

macro_rules! builder_base {
    ($st:ident) => {
        impl $st {
            builder_base!(!_inner);
        }
    };

    ($st:ident$($gen:tt)*) => {
        impl$($gen)* $st$($gen)* {
            builder_base!(!_inner);
        }
    };

    (!_inner) => {
        /// Set requested diagnostic bits.
        pub fn diagnostics(mut self, bits: opcua_types::DiagnosticBits) -> Self {
            self.header.header.return_diagnostics = bits;
            self
        }

        /// Set the timeout for this request. Defaults to session timeout.
        pub fn timeout(mut self, timeout: std::time::Duration) -> Self {
            self.header.header.timeout_hint = timeout.as_millis().min(u32::MAX as u128) as u32;
            self.header.timeout = timeout;
            self
        }

        /// Set the audit entry ID for the request.
        pub fn audit_entry_id(mut self, entry: impl Into<opcua_types::UAString>) -> Self {
            self.header.header.audit_entry_id = entry.into();
            self
        }

        /// Only send this request on the session with internal ID `session_id`, as returned by
        /// [`Session::session_id`](crate::Session::session_id).
        ///
        /// The internal ID changes when the client replaces a session the server no longer
        /// accepts with a new one. Pin a request that names server-assigned IDs, such as
        /// subscription or monitored item IDs, to the session those IDs came from: if the
        /// request was built for a later session, sending it fails with `BadSessionIdInvalid`
        /// and nothing is sent to the server. Read the session ID before the request that
        /// obtained the IDs was built, and pin that request too, so the IDs cannot come from a
        /// later session than the pin names.
        pub fn pin_session(mut self, session_id: u32) -> Self {
            self.header.pinned_session_id = Some(session_id);
            self
        }

        /// Get the request header.
        pub fn header(&self) -> &opcua_types::RequestHeader {
            &self.header.header
        }
    }
}

pub(crate) use builder_base;

#[allow(unused)]
macro_rules! builder_warn {
    ($session: expr, $($arg:tt)*) =>  {
        tracing::warn!("session:{} {}", $session.header.session_id, format!($($arg)*));
    }
}
#[allow(unused)]
pub(crate) use builder_warn;

#[allow(unused)]
macro_rules! builder_error {
    ($session: expr, $($arg:tt)*) =>  {
        tracing::error!("session:{} {}", $session.header.session_id, format!($($arg)*));
    }
}
#[allow(unused)]
pub(crate) use builder_error;

#[allow(unused)]
macro_rules! builder_debug {
    ($session: expr, $($arg:tt)*) =>  {
        tracing::debug!("session:{} {}", $session.header.session_id, format!($($arg)*));
    }
}
#[allow(unused)]
pub(crate) use builder_debug;

#[allow(unused)]
macro_rules! builder_trace {
    ($session: expr, $($arg:tt)*) =>  {
        tracing::trace!("session:{} {}", $session.header.session_id, format!($($arg)*));
    }
}
#[allow(unused)]
pub(crate) use builder_trace;
