use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use opcua_core::{comms::secure_channel::SecureChannel, trace_read_lock, trace_write_lock};
use opcua_crypto::{random, CertificateStore, SecurityPolicy, SessionSignatureContext, X509};
use parking_lot::RwLock;
use tokio::sync::Notify;
use tracing::{error, info, warn};

use crate::{authenticator::UserToken, identity_token::IdentityToken, info::ServerInfo};
use opcua_types::{
    ActivateSessionRequest, ActivateSessionResponse, ByteString, CloseSessionRequest,
    CloseSessionResponse, CreateSessionRequest, CreateSessionResponse, Error, MessageSecurityMode,
    NodeId, ResponseHeader, SignatureData, StatusCode,
};

use super::{instance::Session, message_handler::MessageHandler};

static NEXT_SESSION_ID: AtomicU32 = AtomicU32::new(1);

pub(super) fn next_session_id() -> (NodeId, u32) {
    // Session id will be a string identifier
    let session_id = NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed);
    (NodeId::new(1, session_id), session_id)
}

/// Manages all sessions on the server.
pub struct SessionManager {
    sessions: HashMap<NodeId, Arc<RwLock<Session>>>,
    sessions_by_channel_id: HashMap<u32, HashSet<NodeId>>,
    info: Arc<ServerInfo>,
    notify: Arc<Notify>,
}

impl SessionManager {
    pub(crate) fn new(info: Arc<ServerInfo>, notify: Arc<Notify>) -> Self {
        Self {
            sessions: Default::default(),
            sessions_by_channel_id: HashMap::new(),
            info,
            notify,
        }
    }

    /// Get a session by its authentication token.
    pub fn find_by_token(&self, authentication_token: &NodeId) -> Option<Arc<RwLock<Session>>> {
        Self::find_by_token_int(&self.sessions, authentication_token)
    }

    /// Remove and close all sessions created on the given channel that were never activated.
    pub(crate) fn clean_inactive_for_channel(&mut self, channel_id: u32) {
        let Some(ids) = self.sessions_by_channel_id.remove(&channel_id) else {
            return;
        };

        for id in ids {
            let is_inactive = self
                .sessions
                .get(&id)
                .is_some_and(|s| !trace_read_lock!(s).is_activated());
            if is_inactive {
                info!("Closing session {id}, which was never activated before its channel closed");
                self.remove_session(&id);
            }
        }
    }

    fn find_by_token_int(
        sessions: &HashMap<NodeId, Arc<RwLock<Session>>>,
        authentication_token: &NodeId,
    ) -> Option<Arc<RwLock<Session>>> {
        sessions
            .iter()
            .find(|(_, s)| &s.read().authentication_token == authentication_token)
            .map(|p| p.1.clone())
    }

    pub(crate) fn create_session(
        &mut self,
        channel: &mut SecureChannel,
        certificate_store: &CertificateStore,
        request: &CreateSessionRequest,
    ) -> Result<CreateSessionResponse, StatusCode> {
        // TODO: Auditing and diagnostics.
        let endpoints = self
            .info
            .new_endpoint_descriptions(request.endpoint_url.as_ref());
        // TODO request.endpoint_url should match hostname of server application certificate
        // Find matching end points for this url
        if request.endpoint_url.is_empty() {
            error!("Create session was passed an null endpoint url");
            return Err(StatusCode::BadTcpEndpointUrlInvalid);
        }

        if !self.info.endpoint_exists(
            request.endpoint_url.as_ref(),
            channel.security_policy(),
            channel.security_mode(),
        ) {
            error!(
                "create_session, Endpoint dues not exist for requested url & mode {}, {:?} / {:?}",
                request.endpoint_url,
                channel.security_policy(),
                channel.security_mode()
            );
            return Err(StatusCode::BadTcpEndpointUrlInvalid);
        }

        let Some(endpoints) = endpoints else {
            return Err(StatusCode::BadTcpEndpointUrlInvalid);
        };

        let security_policy = channel.security_policy();

        if !matches!(security_policy, SecurityPolicy::None)
            && request.client_nonce.len() < self.info.config.session_nonce_length
        {
            error!("Create session was passed a client nonce that is too short, expected at least {} bytes, got {}", 
                self.info.config.session_nonce_length, request.client_nonce.len()
            );
            return Err(StatusCode::BadNonceInvalid);
        }

        let client_certificate = if security_policy != SecurityPolicy::None {
            let cert = opcua_crypto::X509::from_byte_string(&request.client_certificate)?;
            certificate_store.validate_application_instance_cert(
                &cert,
                security_policy,
                None,
                Some(request.client_description.application_uri.as_ref()),
            )?;
            // OPC UA Part 4, 5.7.2.2: If the SecurityMode is not None, the Server shall verify
            // that this certificate is the same as the one used to create the SecureChannel.
            if channel.security_mode() != MessageSecurityMode::None
                && !same_certificate(Some(&cert), channel.remote_cert().as_ref())
            {
                error!("Create session was passed a client certificate that does not match the one used to create the secure channel");
                return Err(StatusCode::BadSecurityChecksFailed);
            }
            Some(cert)
        } else {
            None
        };

        // Only make room once the request is known to be valid, so that an invalid
        // request cannot be used to evict other sessions. Check the per-channel limit
        // first, so that a channel over its limit doesn't evict sessions on other channels.
        self.check_channel_session_limit(channel.secure_channel_id())?;
        self.make_room_for_session()?;

        let session_timeout = self
            .info
            .config
            .max_session_timeout_ms
            .min(request.requested_session_timeout.floor() as u64);
        let max_request_message_size = self.info.config.limits.max_message_size as u32;

        // Use the certificate and key of the channel, not whatever is currently in the
        // certificate store. The client requires that the certificate returned here matches
        // the one used to open the secure channel, and these may differ if the server
        // certificate was reloaded since the channel was opened.
        let server_cert = channel.cert();
        let server_pkey = channel.private_key().cloned();

        let authentication_token = NodeId::new(0, random::byte_string(32));
        let server_nonce = random::byte_string(self.info.config.session_nonce_length);

        let server_signature = match &server_pkey {
            Some(pkey) if security_policy != SecurityPolicy::None => {
                let context = SessionSignatureContext {
                    server_certificate: server_cert.clone(),
                    client_certificate: client_certificate.clone(),
                    client_nonce: request.client_nonce.as_ref().to_vec(),
                    ..channel.session_signature_context()
                };
                context
                    .server_signature_data(security_policy, server_nonce.as_ref())
                    .and_then(|data| {
                        opcua_crypto::create_signature_data(pkey, security_policy, &data)
                    })
                    .unwrap_or_else(|err| {
                        error!(
                            "Cannot create signature data from private key, check log and error {:?}",
                            err
                        );
                        SignatureData::null()
                    })
            }
            _ => SignatureData::null(),
        };
        let server_certificate = server_cert
            .as_ref()
            .map(|c| c.as_byte_string())
            .unwrap_or_else(ByteString::null);
        let server_endpoints = Some(endpoints);

        let session = Session::create(
            &self.info,
            authentication_token.clone(),
            channel.secure_channel_id(),
            session_timeout,
            max_request_message_size,
            request.max_response_message_size,
            request.endpoint_url.clone(),
            security_policy.to_uri().to_string(),
            IdentityToken::None,
            client_certificate,
            server_cert,
            server_pkey,
            server_nonce.clone(),
            request.client_nonce.clone(),
            request.session_name.clone(),
            request.client_description.clone(),
            channel.security_mode(),
        );
        info!("Created new session with ID {}", session.session_id());

        let session_id = session.session_id().clone();
        self.sessions
            .insert(session_id.clone(), Arc::new(RwLock::new(session)));
        self.sessions_by_channel_id
            .entry(channel.secure_channel_id())
            .or_default()
            .insert(session_id.clone());

        // Increment metrics.
        self.info
            .diagnostics
            .set_current_session_count(self.sessions.len() as u32);
        self.info.diagnostics.inc_session_count();

        self.notify.notify_waiters();

        Ok(CreateSessionResponse {
            response_header: ResponseHeader::new_good(&request.request_header),
            session_id,
            authentication_token,
            revised_session_timeout: session_timeout as f64,
            server_nonce,
            server_certificate,
            server_endpoints,
            server_software_certificates: None,
            server_signature,
            max_request_message_size,
        })
    }

    fn verify_client_signature(
        security_policy: SecurityPolicy,
        session: &Session,
        channel: &SecureChannel,
        client_signature: &SignatureData,
    ) -> Result<(), Error> {
        if let Some(client_certificate) = session.client_certificate() {
            // The client signs the server certificate it received in CreateSession, which is
            // the one stored on the session, and with the secure channel enhancements the
            // channel the request came on.
            let data = session
                .signature_context(channel)
                .client_signature_data(security_policy, session.session_nonce().as_ref())?;
            opcua_crypto::verify_signature_data(
                client_signature,
                security_policy,
                client_certificate,
                &data,
            )?;
            Ok(())
        } else {
            Err(Error::new(
                StatusCode::BadUnexpectedError,
                "Client signature verification failed, session has no client certificate",
            ))
        }
    }

    pub(crate) fn expire_session(&mut self, id: &NodeId) {
        if self.remove_session(id).is_some() {
            self.info.diagnostics.inc_session_timeout_count();
            info!("Session {id} has expired, removing it from the session map. Subscriptions will remain until they individually expire");
        }
    }

    /// Close a session after it received a request other than ActivateSession or
    /// CloseSession before it was activated.
    ///
    /// OPC UA Part 4, 5.7.3.1: Failure to call ActivateSession before any other request
    /// shall cause the Server to close the Session.
    ///
    /// The session is checked again under the manager lock, and is only closed if it is
    /// still not activated.
    pub(crate) fn close_unactivated_session(&mut self, session_id: &NodeId) {
        let still_inactive = self
            .sessions
            .get(session_id)
            .is_some_and(|s| !trace_read_lock!(s).is_activated());
        if still_inactive {
            warn!("Closing session {session_id}, which received a request before it was activated");
            self.remove_session(session_id);
        }
    }

    /// Ensure there is room for a new session.
    ///
    /// OPC UA Part 4, 5.7.2.1: To protect against misbehaving Clients and denial of service
    /// attacks, the Server shall close the oldest Session that is not activated before
    /// reaching the maximum number of supported Sessions.
    ///
    /// If the server is full and every session is activated, this fails with
    /// `BadTooManySessions`.
    fn make_room_for_session(&mut self) -> Result<(), StatusCode> {
        let max_sessions = self.info.config.limits.max_sessions;
        while self.sessions.len() >= max_sessions {
            let oldest_inactive = self
                .sessions
                .iter()
                .filter_map(|(id, s)| {
                    let s = trace_read_lock!(s);
                    (!s.is_activated()).then(|| (s.created_at(), id.clone()))
                })
                .min_by_key(|(created_at, _)| *created_at)
                .map(|(_, id)| id);

            let Some(id) = oldest_inactive else {
                warn!(
                    "Rejecting new session, the server has reached its maximum of {max_sessions} sessions, and all of them are activated"
                );
                return Err(StatusCode::BadTooManySessions);
            };

            warn!("Server has reached its maximum of {max_sessions} sessions, closing the oldest session that was never activated, {id}");
            self.remove_session(&id);
        }
        Ok(())
    }

    fn remove_from_channel_index(&mut self, channel_id: u32, session_id: &NodeId) {
        if let Some(ids) = self.sessions_by_channel_id.get_mut(&channel_id) {
            ids.remove(session_id);
            if ids.is_empty() {
                self.sessions_by_channel_id.remove(&channel_id);
            }
        }
    }

    /// Update the channel index after a session was activated on a new channel.
    fn move_session_channel(&mut self, session_id: &NodeId, old_channel: u32, new_channel: u32) {
        self.remove_from_channel_index(old_channel, session_id);
        self.sessions_by_channel_id
            .entry(new_channel)
            .or_default()
            .insert(session_id.clone());
    }

    /// Check that another session may be added to the given channel.
    fn check_channel_session_limit(&self, channel_id: u32) -> Result<(), StatusCode> {
        let max = self.info.config.limits.max_sessions_per_channel;
        if max == 0 {
            return Ok(());
        }
        let count = self
            .sessions_by_channel_id
            .get(&channel_id)
            .map(|s| s.len())
            .unwrap_or_default();
        if count >= max {
            warn!("Rejecting session on secure channel {channel_id}, it already has the maximum of {max} sessions");
            return Err(StatusCode::BadTooManySessions);
        }
        Ok(())
    }

    /// Check that `session_id` may be activated as `user_token`, without exceeding the
    /// limits on sessions per user, or anonymous sessions.
    ///
    /// Only activated sessions count towards these limits, since the user of a session
    /// is not known until it is activated. The session being activated is not counted,
    /// so reactivating a session as the same user is always allowed.
    fn check_user_session_limit(
        &self,
        session_id: &NodeId,
        user_token: &UserToken,
    ) -> Result<(), StatusCode> {
        let limits = &self.info.config.limits;
        let (max, kind) = if user_token.is_anonymous() {
            (limits.max_anonymous_sessions, "anonymous sessions")
        } else {
            (limits.max_sessions_per_user, "sessions for this user")
        };
        if max == 0 {
            return Ok(());
        }

        let count = self
            .sessions
            .iter()
            .filter(|(id, _)| *id != session_id)
            .filter(|(_, s)| {
                let s = trace_read_lock!(s);
                s.is_activated() && s.user_token() == Some(user_token)
            })
            .count();
        if count >= max {
            warn!("Rejecting activation of session {session_id}, the server already has the maximum of {max} {kind}");
            return Err(StatusCode::BadTooManySessions);
        }
        Ok(())
    }

    /// Remove and close a session, return whether it existed.
    pub(crate) fn remove_session(&mut self, session_id: &NodeId) -> Option<Arc<RwLock<Session>>> {
        let session = self.sessions.remove(session_id)?;
        self.info
            .diagnostics
            .set_current_session_count(self.sessions.len() as u32);

        {
            let mut session_l = trace_write_lock!(session);
            self.remove_from_channel_index(session_l.secure_channel_id(), session_id);
            session_l.close();
        }

        Some(session)
    }

    pub(crate) fn check_session_expiry(&self) -> (Instant, Vec<NodeId>) {
        let now = Instant::now();
        let mut expired = Vec::new();
        let mut expiry = now + Duration::from_millis(self.info.config.max_session_timeout_ms);
        for (id, session) in &self.sessions {
            let deadline = session.read().deadline();
            if deadline < now {
                expired.push(id.clone());
            } else if deadline < expiry {
                expiry = deadline;
            }
        }

        (expiry, expired)
    }
}

// This is a non-self method to avoid holding the manager
// across an await point.
pub(crate) async fn close_session(
    mgr_lck: &RwLock<SessionManager>,
    channel: &mut SecureChannel,
    handler: &mut MessageHandler,
    request: &CloseSessionRequest,
) -> Result<CloseSessionResponse, StatusCode> {
    let (session, id, token) = {
        let mut mgr = trace_write_lock!(mgr_lck);
        let Some(session) = mgr.find_by_token(&request.request_header.authentication_token) else {
            return Err(StatusCode::BadSessionIdInvalid);
        };
        let (id, token, session_id) = {
            let session = trace_read_lock!(session);
            let id = session.session_id_numeric();
            let token = session.user_token().cloned();

            let secure_channel_id = channel.secure_channel_id();
            if !session.is_activated() && session.secure_channel_id() != secure_channel_id {
                error!("close_session rejected, secure channel id {} for inactive session does not match one used to create session, {}", secure_channel_id, session.secure_channel_id());
                return Err(StatusCode::BadSecureChannelIdInvalid);
            }
            let session_id = session.session_id().clone();
            (id, token, session_id)
        };

        info!("Closed session with ID {}", session_id);
        let session = mgr.remove_session(&session_id).unwrap();
        (session, id, token)
    };

    if request.delete_subscriptions {
        if let Some(token) = token {
            handler
                .delete_session_subscriptions(id, session, token)
                .await;
        }
        // The token might be None if the session was never activated. No need to delete subscriptions in that case.
    }

    Ok(CloseSessionResponse {
        response_header: ResponseHeader::new_good(&request.request_header),
    })
}

/// Whether `session`'s current nonce still matches `expected` -- i.e. whether it's safe to commit
/// an activation that was authenticated against `expected` some time ago (across an `.await`
/// where no lock was held on `session`). See `activate_session`'s own use of this.
/// Whether two certificates are the same, comparing their DER encoding.
/// Two missing certificates are considered the same.
pub(super) fn same_certificate(a: Option<&X509>, b: Option<&X509>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => match (a.to_der(), b.to_der()) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        },
        _ => false,
    }
}

/// Check that an activated session may be transferred to `channel`.
///
/// OPC UA Part 4, 5.7.3.1: When a session is activated on a new SecureChannel, the Server
/// shall verify that the certificate the Client used to create the new SecureChannel is the
/// same as the certificate used to create the original SecureChannel, and that the
/// SecurityPolicy and SecurityMode are the same.
///
/// The Client must also supply a UserIdentityToken with the same ClientUserId as the token
/// currently associated with the Session, and if an Anonymous UserIdentityToken is used,
/// ActivateSession over a new SecureChannel shall fail if the SecureChannel is using Sign.
/// `user_token` is the user the client authenticated as in this request.
fn check_session_transfer(
    session: &Session,
    channel: &SecureChannel,
    security_policy: SecurityPolicy,
    security_mode: MessageSecurityMode,
    user_token: &UserToken,
) -> Result<(), StatusCode> {
    if security_policy.to_uri() != session.security_policy_uri()
        || security_mode != session.message_security_mode()
    {
        error!(
            "activate session, rejected transfer of session {} to secure channel {}: security policy/mode {} / {:?} does not match the session's {} / {:?}",
            session.session_id(),
            channel.secure_channel_id(),
            security_policy.to_uri(),
            security_mode,
            session.security_policy_uri(),
            session.message_security_mode()
        );
        return Err(StatusCode::BadSecurityChecksFailed);
    }

    if security_mode != MessageSecurityMode::None
        && !same_certificate(channel.remote_cert().as_ref(), session.client_certificate())
    {
        error!(
            "activate session, rejected transfer of session {} to secure channel {}: client certificate does not match the one used to create the session",
            session.session_id(),
            channel.secure_channel_id()
        );
        return Err(StatusCode::BadSecurityChecksFailed);
    }

    if session.user_token() != Some(user_token) {
        error!(
            "activate session, rejected transfer of session {} to secure channel {}: the user identity differs from the one the session was activated with",
            session.session_id(),
            channel.secure_channel_id()
        );
        return Err(StatusCode::BadIdentityChangeNotSupported);
    }

    if user_token.is_anonymous() && security_mode == MessageSecurityMode::Sign {
        error!(
            "activate session, rejected transfer of anonymous session {} to secure channel {}, which uses Sign",
            session.session_id(),
            channel.secure_channel_id()
        );
        return Err(StatusCode::BadIdentityTokenRejected);
    }

    Ok(())
}

fn nonce_still_current(session: &Session, expected: &ByteString) -> bool {
    session.session_nonce() == expected
}

pub(crate) async fn activate_session(
    mgr_lck: &RwLock<SessionManager>,
    channel: &mut SecureChannel,
    request: &ActivateSessionRequest,
    handler: &mut MessageHandler,
) -> Result<ActivateSessionResponse, StatusCode> {
    let security_policy = channel.security_policy();
    let security_mode = channel.security_mode();
    let secure_channel_id = channel.secure_channel_id();
    let (endpoint_url, session_nonce, signature_context, server_pkey, session_lck, info) = {
        let mgr = trace_read_lock!(mgr_lck);
        let Some(session_lck) = mgr.find_by_token(&request.request_header.authentication_token)
        else {
            return Err(StatusCode::BadSessionIdInvalid);
        };

        let (endpoint_url, session_nonce, signature_context, server_pkey) = {
            let session = trace_read_lock!(session_lck);
            session.validate_timed_out()?;

            let endpoint_url = session.endpoint_url().to_string();

            if !mgr
                .info
                .endpoint_exists(&endpoint_url, security_policy, security_mode)
            {
                error!("activate_session, Endpoint dues not exist for requested url & mode {}, {:?} / {:?}",
                endpoint_url, security_policy, security_mode);
                return Err(StatusCode::BadTcpEndpointUrlInvalid);
            }

            if security_policy != SecurityPolicy::None {
                SessionManager::verify_client_signature(
                    security_policy,
                    &session,
                    channel,
                    &request.client_signature,
                )?;
            }
            (
                endpoint_url,
                session.session_nonce().clone(),
                session.signature_context(channel),
                session.server_private_key().cloned(),
            )
        };
        (
            endpoint_url,
            session_nonce,
            signature_context,
            server_pkey,
            session_lck,
            mgr.info.clone(),
        )
    };

    // The session nonce is independent of the secure channel nonce, which may be a much
    // larger Diffie-Hellman public key. Use the same length as in CreateSession.
    let server_nonce = if security_policy == SecurityPolicy::None {
        ByteString::null()
    } else {
        random::byte_string(info.config.session_nonce_length)
    };

    let user_token = info
        .authenticate_endpoint(
            request,
            &endpoint_url,
            security_policy,
            security_mode,
            request.user_identity_token.clone(),
            &session_nonce,
            &signature_context,
            &server_pkey,
        )
        .await?;

    let (server_nonce, session_id) = {
        // Take the manager lock for the whole commit. The session limits below need to look at
        // other sessions, and checking and committing atomically means concurrent activations
        // cannot both slip under a limit. The manager lock is always taken before session locks.
        let mut mgr = trace_write_lock!(mgr_lck);
        let mut session = trace_write_lock!(session_lck);
        let old_channel_id = session.secure_channel_id();
        let session_node_id = session.session_id().clone();

        // The session may have been closed or expired while we were authenticating.
        if !mgr.sessions.contains_key(&session_node_id) {
            return Err(StatusCode::BadSessionIdInvalid);
        }

        if !session.is_activated() && session.secure_channel_id() != secure_channel_id {
            error!("activate session, rejected secure channel id {} for inactive session does not match one used to create session, {}", secure_channel_id, session.secure_channel_id());
            return Err(StatusCode::BadSecureChannelIdInvalid);
        }

        if session.is_activated() && session.secure_channel_id() != secure_channel_id {
            // The session is being transferred to a new channel.
            check_session_transfer(
                &session,
                channel,
                security_policy,
                security_mode,
                &user_token,
            )?;
            mgr.check_channel_session_limit(secure_channel_id)?;
        }

        mgr.check_user_session_limit(&session_node_id, &user_token)?;

        // The session nonce was snapshotted above under a read lock, then `authenticate_endpoint`
        // awaited with no lock held. If a second, concurrent ActivateSession for the same session
        // completed in that window, it rotated the nonce (see `Session::activate`'s
        // `server_nonce`/`session_nonce` update) -- committing this activation anyway would let a
        // stale, already-superseded nonce activate, weakening the replay/freshness guarantee the
        // nonce exists to provide. Re-check under the same write lock that commits the activation.
        if !nonce_still_current(&session, &session_nonce) {
            return Err(StatusCode::BadNonceInvalid);
        }

        // TODO: If the user identity changed here, we need to re-check permissions for any created monitored items.
        // It may be possible to just create a "fake" UserAccessLevel for each monitored item and pass it to the auth manager.
        // The standard also mentions that a server may need to
        // "Tear down connections to an underlying system and re-establish them using the new credentials". We need some way to
        // handle this eventuality, perhaps a dedicated node-manager endpoint that can be called here.
        session.activate(
            secure_channel_id,
            server_nonce,
            IdentityToken::new(request.user_identity_token.clone()),
            request.locale_ids.clone(),
            user_token.clone(),
        );
        let result = (
            session.session_nonce().clone(),
            session.session_id_numeric(),
        );
        drop(session);

        if old_channel_id != secure_channel_id {
            mgr.move_session_channel(&session_node_id, old_channel_id, secure_channel_id);
        }
        result
    };

    let namespaces = handler.get_namespaces_for_user(session_lck.clone(), session_id, user_token);
    {
        channel.set_namespaces(namespaces);
    }

    // TODO: Audit

    Ok(ActivateSessionResponse {
        response_header: ResponseHeader::new_good(&request.request_header),
        server_nonce,
        results: None,
        diagnostic_infos: None,
    })
}

#[cfg(test)]
mod tests {
    use opcua_core::comms::secure_channel::SecureChannel;
    use std::sync::Arc;

    use opcua_crypto::{
        random, CertificateStore, CertificateStoreConfig, SecureChannelRole, SecurityPolicy,
        X509Data, X509,
    };
    use opcua_types::{ApplicationDescription, MessageSecurityMode, NodeId, StatusCode, UAString};

    use crate::{
        authenticator::UserToken, config::ANONYMOUS_USER_TOKEN_ID, identity_token::IdentityToken,
        ServerBuilder,
    };

    use parking_lot::RwLock;

    use super::{
        check_session_transfer, nonce_still_current, same_certificate, Session, SessionManager,
    };

    /// `nonce_still_current` is what `activate_session` re-checks under the write lock that
    /// commits an activation, guarding against a stale nonce (captured before an intervening
    /// `.await`) committing after a concurrent activation has already rotated it. This test
    /// exercises that check directly, in isolation from the concurrency it protects against.
    #[tokio::test]
    async fn nonce_still_current_detects_rotation() {
        let (_server, handle) = ServerBuilder::new_anonymous("nonce check test")
            .without_node_managers()
            .build()
            .expect("test server should build");
        let info = handle.info();

        let initial_nonce = random::byte_string(32);
        let mut session = Session::create(
            info,
            NodeId::new(0, 1),
            1,
            60_000,
            0,
            0,
            UAString::from("opc.tcp://localhost"),
            "http://opcfoundation.org/UA/SecurityPolicy#None".to_string(),
            IdentityToken::None,
            None,
            None,
            None,
            initial_nonce.clone(),
            opcua_types::ByteString::null(),
            UAString::from("nonce-check-test"),
            ApplicationDescription::default(),
            MessageSecurityMode::None,
        );

        assert!(nonce_still_current(&session, &initial_nonce));

        // Simulates a concurrent, intervening ActivateSession completing and rotating the
        // nonce while this activation's own authentication step was in flight.
        let rotated_nonce = random::byte_string(32);
        assert_ne!(initial_nonce, rotated_nonce);
        session.activate(
            1,
            rotated_nonce.clone(),
            IdentityToken::None,
            None,
            UserToken("someone-else".to_string()),
        );

        assert!(
            !nonce_still_current(&session, &initial_nonce),
            "a rotated nonce must not still compare equal to the stale, pre-rotation snapshot"
        );
        assert!(nonce_still_current(&session, &rotated_nonce));
    }

    fn make_cert() -> X509 {
        let data = X509Data {
            key_size: 1024,
            common_name: "client".to_string(),
            organization: "org".to_string(),
            organizational_unit: "unit".to_string(),
            country: "EN".to_string(),
            state: "London".to_string(),
            alt_host_names: vec!["urn:client".to_string()].into(),
            certificate_duration_days: 60,
        };
        X509::cert_and_pkey(&data).unwrap().0
    }

    fn make_channel(
        id: u32,
        policy: SecurityPolicy,
        mode: MessageSecurityMode,
        remote_cert: Option<X509>,
    ) -> SecureChannel {
        // The store points at a directory that doesn't exist. Nothing is written to it,
        // and the channel just has no application certificate, which these tests don't need.
        let store = CertificateStore::new(
            std::path::Path::new("./nonexistent-pki"),
            CertificateStoreConfig::default(),
        );
        let mut channel = SecureChannel::new(
            Arc::new(store),
            SecureChannelRole::Server,
            Default::default(),
        );
        channel.set_secure_channel_id(id);
        channel.set_security_policy(policy);
        channel.set_security_mode(mode);
        channel.set_remote_cert(remote_cert);
        channel
    }

    #[tokio::test]
    async fn session_transfer_requires_same_certificate_and_security() {
        let (_server, handle) = ServerBuilder::new_anonymous("session transfer test")
            .without_node_managers()
            .build()
            .expect("test server should build");
        let info = handle.info();

        let client_cert = make_cert();
        let other_cert = make_cert();
        let policy = SecurityPolicy::Basic256Sha256;
        let mode = MessageSecurityMode::SignAndEncrypt;

        let mut session = Session::create(
            info,
            NodeId::new(0, 1),
            1,
            60_000,
            0,
            0,
            UAString::from("opc.tcp://localhost"),
            policy.to_uri().to_string(),
            IdentityToken::None,
            Some(client_cert.clone()),
            None,
            None,
            random::byte_string(32),
            opcua_types::ByteString::null(),
            UAString::from("transfer-test"),
            ApplicationDescription::default(),
            mode,
        );
        let alice = UserToken("alice".to_string());
        session.activate(
            1,
            random::byte_string(32),
            IdentityToken::None,
            None,
            alice.clone(),
        );

        // Same certificate, policy, mode and user: allowed.
        let channel = make_channel(2, policy, mode, Some(client_cert.clone()));
        assert!(check_session_transfer(&session, &channel, policy, mode, &alice).is_ok());

        // Different client certificate.
        let channel = make_channel(2, policy, mode, Some(other_cert));
        assert_eq!(
            check_session_transfer(&session, &channel, policy, mode, &alice),
            Err(StatusCode::BadSecurityChecksFailed)
        );

        // No client certificate.
        let channel = make_channel(2, policy, mode, None);
        assert_eq!(
            check_session_transfer(&session, &channel, policy, mode, &alice),
            Err(StatusCode::BadSecurityChecksFailed)
        );

        // Different security mode.
        let channel = make_channel(
            2,
            policy,
            MessageSecurityMode::Sign,
            Some(client_cert.clone()),
        );
        assert_eq!(
            check_session_transfer(
                &session,
                &channel,
                policy,
                MessageSecurityMode::Sign,
                &alice
            ),
            Err(StatusCode::BadSecurityChecksFailed)
        );

        // Different security policy.
        let other_policy = SecurityPolicy::Aes128Sha256RsaOaep;
        let channel = make_channel(2, other_policy, mode, Some(client_cert.clone()));
        assert_eq!(
            check_session_transfer(&session, &channel, other_policy, mode, &alice),
            Err(StatusCode::BadSecurityChecksFailed)
        );

        // Different user.
        let channel = make_channel(2, policy, mode, Some(client_cert.clone()));
        let bob = UserToken("bob".to_string());
        assert_eq!(
            check_session_transfer(&session, &channel, policy, mode, &bob),
            Err(StatusCode::BadIdentityChangeNotSupported)
        );
        let anonymous = UserToken(ANONYMOUS_USER_TOKEN_ID.to_string());
        assert_eq!(
            check_session_transfer(&session, &channel, policy, mode, &anonymous),
            Err(StatusCode::BadIdentityChangeNotSupported)
        );
    }

    #[tokio::test]
    async fn anonymous_session_transfer_fails_on_sign() {
        let (_server, handle) = ServerBuilder::new_anonymous("anonymous transfer test")
            .without_node_managers()
            .build()
            .expect("test server should build");
        let client_cert = make_cert();
        let policy = SecurityPolicy::Basic256Sha256;
        let anonymous = UserToken(ANONYMOUS_USER_TOKEN_ID.to_string());

        for (mode, expected) in [
            (
                MessageSecurityMode::Sign,
                Err(StatusCode::BadIdentityTokenRejected),
            ),
            (MessageSecurityMode::SignAndEncrypt, Ok(())),
        ] {
            let mut session = Session::create(
                handle.info(),
                NodeId::new(0, 1),
                1,
                60_000,
                0,
                0,
                UAString::from("opc.tcp://localhost"),
                policy.to_uri().to_string(),
                IdentityToken::None,
                Some(client_cert.clone()),
                None,
                None,
                random::byte_string(32),
                opcua_types::ByteString::null(),
                UAString::from("anonymous-transfer-test"),
                ApplicationDescription::default(),
                mode,
            );
            session.activate(
                1,
                random::byte_string(32),
                IdentityToken::None,
                None,
                anonymous.clone(),
            );
            let channel = make_channel(2, policy, mode, Some(client_cert.clone()));
            assert_eq!(
                check_session_transfer(&session, &channel, policy, mode, &anonymous),
                expected,
                "anonymous transfer to a {mode:?} channel"
            );
        }
    }

    fn insert_session(mgr: &mut SessionManager, activated: bool) -> NodeId {
        insert_session_for(mgr, 1, activated.then_some("user"))
    }

    /// Insert a session on `channel`. If `user` is set, the session is activated as that user.
    fn insert_session_for(mgr: &mut SessionManager, channel: u32, user: Option<&str>) -> NodeId {
        let mut session = Session::create(
            &mgr.info,
            NodeId::new(0, random::byte_string(16)),
            channel,
            60_000,
            0,
            0,
            UAString::from("opc.tcp://localhost"),
            SecurityPolicy::None.to_uri().to_string(),
            IdentityToken::None,
            None,
            None,
            None,
            random::byte_string(32),
            opcua_types::ByteString::null(),
            UAString::from("eviction-test"),
            ApplicationDescription::default(),
            MessageSecurityMode::None,
        );
        if let Some(user) = user {
            session.activate(
                channel,
                random::byte_string(32),
                IdentityToken::None,
                None,
                UserToken(user.to_string()),
            );
        }
        let id = session.session_id().clone();
        mgr.sessions
            .insert(id.clone(), Arc::new(RwLock::new(session)));
        mgr.sessions_by_channel_id
            .entry(channel)
            .or_default()
            .insert(id.clone());
        id
    }

    #[tokio::test]
    async fn close_unactivated_session_only_closes_inactive() {
        let (_server, handle) = ServerBuilder::new_anonymous("close unactivated test")
            .without_node_managers()
            .build()
            .expect("test server should build");
        let mut mgr = SessionManager::new(handle.info().clone(), Default::default());

        let inactive = insert_session_for(&mut mgr, 1, None);
        let active = insert_session_for(&mut mgr, 1, Some("user"));

        mgr.close_unactivated_session(&inactive);
        mgr.close_unactivated_session(&active);
        assert!(!mgr.sessions.contains_key(&inactive));
        assert!(mgr.sessions.contains_key(&active));
        assert!(!mgr.sessions_by_channel_id[&1].contains(&inactive));
    }

    #[tokio::test]
    async fn channel_session_limit() {
        let (_server, handle) = ServerBuilder::new_anonymous("channel limit test")
            .without_node_managers()
            .max_sessions_per_channel(2)
            .build()
            .expect("test server should build");
        let mut mgr = SessionManager::new(handle.info().clone(), Default::default());

        assert_eq!(mgr.check_channel_session_limit(1), Ok(()));
        insert_session_for(&mut mgr, 1, None);
        insert_session_for(&mut mgr, 1, Some("user"));
        assert_eq!(
            mgr.check_channel_session_limit(1),
            Err(StatusCode::BadTooManySessions)
        );
        // Other channels are unaffected.
        assert_eq!(mgr.check_channel_session_limit(2), Ok(()));
    }

    #[tokio::test]
    async fn user_session_limit() {
        let (_server, handle) = ServerBuilder::new_anonymous("user limit test")
            .without_node_managers()
            .max_sessions_per_user(2)
            .build()
            .expect("test server should build");
        let mut mgr = SessionManager::new(handle.info().clone(), Default::default());
        let alice = UserToken("alice".to_string());

        let first = insert_session_for(&mut mgr, 1, Some("alice"));
        // Inactive sessions and other users don't count.
        let pending = insert_session_for(&mut mgr, 1, None);
        insert_session_for(&mut mgr, 1, Some("bob"));
        assert_eq!(mgr.check_user_session_limit(&pending, &alice), Ok(()));

        insert_session_for(&mut mgr, 1, Some("alice"));
        assert_eq!(
            mgr.check_user_session_limit(&pending, &alice),
            Err(StatusCode::BadTooManySessions)
        );
        // Reactivating one of alice's sessions as alice is still allowed.
        assert_eq!(mgr.check_user_session_limit(&first, &alice), Ok(()));
        // The per-user limit does not apply to anonymous sessions.
        let anonymous = UserToken(ANONYMOUS_USER_TOKEN_ID.to_string());
        assert_eq!(mgr.check_user_session_limit(&pending, &anonymous), Ok(()));
    }

    #[tokio::test]
    async fn anonymous_session_limit() {
        let (_server, handle) = ServerBuilder::new_anonymous("anonymous limit test")
            .without_node_managers()
            .max_anonymous_sessions(1)
            .build()
            .expect("test server should build");
        let mut mgr = SessionManager::new(handle.info().clone(), Default::default());
        let anonymous = UserToken(ANONYMOUS_USER_TOKEN_ID.to_string());

        insert_session_for(&mut mgr, 1, Some(ANONYMOUS_USER_TOKEN_ID));
        let pending = insert_session_for(&mut mgr, 2, None);
        assert_eq!(
            mgr.check_user_session_limit(&pending, &anonymous),
            Err(StatusCode::BadTooManySessions)
        );
        // Named users are not affected by the anonymous limit.
        let alice = UserToken("alice".to_string());
        assert_eq!(mgr.check_user_session_limit(&pending, &alice), Ok(()));
    }

    #[tokio::test]
    async fn make_room_evicts_oldest_inactive_session() {
        let (_server, handle) = ServerBuilder::new_anonymous("eviction test")
            .without_node_managers()
            .max_sessions(3)
            .build()
            .expect("test server should build");
        let mut mgr = SessionManager::new(handle.info().clone(), Default::default());

        let active = insert_session(&mut mgr, true);
        let oldest_inactive = insert_session(&mut mgr, false);
        // Make sure the creation times differ.
        std::thread::sleep(std::time::Duration::from_millis(2));
        let newer_inactive = insert_session(&mut mgr, false);

        // Full, so the oldest inactive session is evicted.
        assert_eq!(mgr.make_room_for_session(), Ok(()));
        assert_eq!(mgr.sessions.len(), 2);
        assert!(mgr.sessions.contains_key(&active));
        assert!(!mgr.sessions.contains_key(&oldest_inactive));
        assert!(mgr.sessions.contains_key(&newer_inactive));
        assert!(!mgr.sessions_by_channel_id[&1].contains(&oldest_inactive));

        // Not full, nothing is evicted.
        assert_eq!(mgr.make_room_for_session(), Ok(()));
        assert_eq!(mgr.sessions.len(), 2);

        // Full of activated sessions only: rejected, nothing is evicted.
        mgr.remove_session(&newer_inactive);
        insert_session(&mut mgr, true);
        insert_session(&mut mgr, true);
        assert_eq!(
            mgr.make_room_for_session(),
            Err(StatusCode::BadTooManySessions)
        );
        assert_eq!(mgr.sessions.len(), 3);
    }

    #[test]
    fn same_certificate_compares_der() {
        let a = make_cert();
        let b = make_cert();
        assert!(same_certificate(Some(&a), Some(&a.clone())));
        assert!(!same_certificate(Some(&a), Some(&b)));
        assert!(!same_certificate(Some(&a), None));
        assert!(!same_certificate(None, Some(&a)));
        assert!(same_certificate(None, None));
    }

    mod channel_binding {
        use std::{path::Path, sync::Arc};

        use opcua_core::{
            comms::{
                chunker::Chunker, secure_channel::SecureChannel,
                sequence_number::SequenceNumberHandle,
            },
            Message, RequestMessage, ResponseMessage,
        };
        use opcua_crypto::{
            create_signature_data, random, CertificateStore, CertificateStoreConfig, PrivateKey,
            SecureChannelRole, SecurityPolicy, SessionSignatureContext, X509Data, X509,
        };
        use opcua_types::{
            ApplicationDescription, MessageSecurityMode, NodeId, OpenSecureChannelRequest,
            OpenSecureChannelResponse, SecurityTokenRequestType, StatusCode, UAString,
        };

        use super::{Session, SessionManager};
        use crate::{identity_token::IdentityToken, ServerBuilder};

        const POLICY: SecurityPolicy = SecurityPolicy::RsaDhAesGcm;
        const MODE: MessageSecurityMode = MessageSecurityMode::SignAndEncrypt;

        fn make_keys(name: &str) -> (X509, PrivateKey) {
            X509::cert_and_pkey(&X509Data {
                key_size: 2048,
                common_name: name.to_string(),
                organization: "org".to_string(),
                organizational_unit: "unit".to_string(),
                country: "EN".to_string(),
                state: "London".to_string(),
                alt_host_names: vec![format!("urn:{name}")].into(),
                certificate_duration_days: 60,
            })
            .unwrap()
        }

        fn rsa_dh_channel(
            role: SecureChannelRole,
            own: &(X509, PrivateKey),
            remote: &X509,
        ) -> SecureChannel {
            let store = CertificateStore::new(
                Path::new("./nonexistent-pki"),
                CertificateStoreConfig::default(),
            );
            let mut channel = SecureChannel::new(Arc::new(store), role, Default::default());
            channel.set_security_policy(POLICY);
            channel.set_security_mode(MODE);
            channel.set_cert(Some(own.0.clone()));
            channel.set_private_key(Some(own.1.clone()));
            channel.set_remote_cert(Some(remote.clone()));
            channel
        }

        /// Encode a single chunk message and apply the channel's security to it.
        fn seal(channel: &SecureChannel, message: &impl Message) -> Vec<u8> {
            let chunks =
                Chunker::encode(SequenceNumberHandle::new(false), 1, 0, 0, channel, message)
                    .unwrap();
            assert_eq!(chunks.len(), 1);
            let mut out = vec![0u8; chunks[0].data.len() + 4096];
            let size = channel.apply_security(&chunks[0], 0, &mut out).unwrap();
            out.truncate(size);
            out
        }

        /// Open an RSA-DH channel with a real OpenSecureChannel exchange, returning its
        /// client and server ends, which then share a channel thumbprint. Like a real
        /// exchange, the messages carry fresh Diffie-Hellman public keys, which make each
        /// channel's thumbprint unique.
        fn open_channel(
            client_keys: &(X509, PrivateKey),
            server_keys: &(X509, PrivateKey),
        ) -> (SecureChannel, SecureChannel) {
            let mut client = rsa_dh_channel(SecureChannelRole::Client, client_keys, &server_keys.0);
            let mut server = rsa_dh_channel(SecureChannelRole::Server, server_keys, &client_keys.0);
            client.begin_key_exchange();
            server.begin_key_exchange();
            let request: RequestMessage = OpenSecureChannelRequest {
                request_header: Default::default(),
                client_protocol_version: 0,
                request_type: SecurityTokenRequestType::Issue,
                security_mode: MODE,
                client_nonce: client.local_nonce_as_byte_string(),
                requested_lifetime: 60_000,
            }
            .into();
            server
                .verify_and_remove_security_server(seal(&client, &request).into(), 0)
                .unwrap();
            let response: ResponseMessage = OpenSecureChannelResponse {
                response_header: Default::default(),
                server_protocol_version: 0,
                security_token: Default::default(),
                server_nonce: server.local_nonce_as_byte_string(),
            }
            .into();
            client
                .verify_and_remove_security(seal(&server, &response).into(), 0)
                .unwrap();
            assert!(client.channel_thumbprint().is_some());
            assert_eq!(client.channel_thumbprint(), server.channel_thumbprint());
            (client, server)
        }

        /// With the secure channel enhancements, the client signature in ActivateSession
        /// covers the channel it is sent on (Part 4, 6.1.8). A signature made for one
        /// channel is rejected on another, even between the same client and server, so a
        /// captured ActivateSession cannot move the session to another channel.
        #[tokio::test]
        async fn client_signature_is_bound_to_the_channel() {
            let (_server, handle) = ServerBuilder::new_anonymous("channel binding test")
                .without_node_managers()
                .build()
                .expect("test server should build");
            let client_keys = make_keys("client");
            let server_keys = make_keys("server");
            let (client_a, server_a) = open_channel(&client_keys, &server_keys);
            let (_, server_b) = open_channel(&client_keys, &server_keys);
            assert_ne!(server_a.channel_thumbprint(), server_b.channel_thumbprint());

            let client_nonce = random::byte_string(32);
            let session_nonce = random::byte_string(32);
            let session = Session::create(
                handle.info(),
                NodeId::new(0, 1),
                1,
                60_000,
                0,
                0,
                UAString::from("opc.tcp://localhost"),
                POLICY.to_uri().to_string(),
                IdentityToken::None,
                Some(client_keys.0.clone()),
                Some(server_keys.0.clone()),
                Some(server_keys.1.clone()),
                session_nonce.clone(),
                client_nonce.clone(),
                UAString::from("channel-binding-test"),
                ApplicationDescription::default(),
                MODE,
            );

            // The client signs for channel A, from its own end of the channel.
            let context = SessionSignatureContext {
                server_certificate: Some(server_keys.0.clone()),
                client_certificate: Some(client_keys.0.clone()),
                client_nonce: client_nonce.as_ref().to_vec(),
                ..client_a.session_signature_context()
            };
            let data = context
                .client_signature_data(POLICY, session_nonce.as_ref())
                .unwrap();
            let signature = create_signature_data(&client_keys.1, POLICY, &data).unwrap();

            SessionManager::verify_client_signature(POLICY, &session, &server_a, &signature)
                .unwrap();
            let err =
                SessionManager::verify_client_signature(POLICY, &session, &server_b, &signature)
                    .unwrap_err();
            assert_eq!(err.status(), StatusCode::BadSecurityChecksFailed);
        }
    }
}
