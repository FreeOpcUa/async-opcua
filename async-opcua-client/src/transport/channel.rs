use std::{str::FromStr, sync::Arc, time::Duration};

use crate::{
    session::{process_unexpected_response, EndpointInfo},
    transport::core::TransportPollResult,
};
use arc_swap::{ArcSwap, ArcSwapOption};
use futures::{future::BoxFuture, FutureExt};
use opcua_core::{
    comms::secure_channel::SecureChannel, sync::RwLock, trace_read_lock, trace_write_lock,
    RequestMessage, ResponseMessage,
};
use opcua_crypto::{
    CertificateStore, PrivateKey, SecureChannelRole, SecurityPolicy, SessionSignatureContext, X509,
};
use opcua_types::{
    ByteString, CloseSecureChannelRequest, ContextOwned, Error, IntegerId, NodeId, RequestHeader,
    SecurityTokenRequestType, StatusCode,
};
use tokio::sync::mpsc::Sender;
use tracing::{debug, debug_span, error, Instrument};

use super::{
    connect::{Connector, Transport},
    state::{Request, RequestSend, SecureChannelState},
};

use crate::{
    retry::SessionRetryPolicy,
    transport::{tcp::TransportConfiguration, OutgoingMessage},
};

// This is an arbitrary limit which should never be reached in practice,
// it's just a safety net to prevent the client from consuming too much
// memory if it gets into an unexpected (bad) state.
const MAX_INFLIGHT_MESSAGES: usize = 1_000_000;

/// Wrapper around an open secure channel
pub struct AsyncSecureChannel {
    endpoint_info: EndpointInfo,
    session_retry_policy: SessionRetryPolicy,
    pub(crate) secure_channel: Arc<RwLock<SecureChannel>>,
    certificate_store: Arc<CertificateStore>,
    transport_config: TransportConfiguration,
    state: Arc<SecureChannelState>,
    issue_channel_lock:
        tokio::sync::Mutex<Option<BoxFuture<'static, Result<ResponseMessage, Error>>>>,
    channel_lifetime: u32,

    request_send: ArcSwapOption<RequestSend>,
    encoding_context: Arc<RwLock<ContextOwned>>,
    /// The last server nonce of the session, from the CreateSession or ActivateSession
    /// response. The next ActivateSession uses it to prove possesion of the client certificate
    /// and user token (Part 4, 5.7.3).
    session_nonce: ArcSwap<ByteString>,
    /// The client nonce sent in CreateSession, which the session handshake signatures cover
    /// with the secure channel enhancements (Part 4, 6.1.8).
    session_client_nonce: ArcSwap<ByteString>,
}

/// Event loop for a secure channel. This must be polled to make progress.
pub struct SecureChannelEventLoop<T> {
    transport: T,
}

impl<T: Transport + Send + Sync + 'static> SecureChannelEventLoop<T> {
    /// Poll the channel, processing any pending incoming or outgoing messages and returning the
    /// action that was taken.
    pub async fn poll(&mut self) -> TransportPollResult {
        self.transport.poll().await
    }

    /// Get the URL of the connected server.
    /// This was either the URL used to establish the connection, or the URL
    /// reported by the server in ReverseHello.
    pub fn connected_url(&self) -> &str {
        self.transport.connected_url()
    }
}

impl AsyncSecureChannel {
    pub(crate) fn make_request_header(&self, timeout: Duration) -> RequestHeader {
        self.state.make_request_header(timeout)
    }

    /// Get the next request handle on the channel.
    pub fn request_handle(&self) -> IntegerId {
        self.state.request_handle()
    }

    pub(crate) fn update_from_created_session(
        &self,
        nonce: &ByteString,
        client_nonce: &ByteString,
        certificate: Option<X509>,
        auth_token: &NodeId,
    ) -> Result<(), Error> {
        let mut secure_channel = trace_write_lock!(self.secure_channel);
        self.set_session_nonce(secure_channel.security_policy(), nonce)?;
        self.session_client_nonce
            .store(Arc::new(client_nonce.clone()));
        secure_channel.set_remote_cert(certificate);
        self.set_auth_token(auth_token.clone());
        Ok(())
    }

    pub(crate) fn update_from_activated_session(
        &self,
        server_nonce: &ByteString,
    ) -> Result<(), Error> {
        self.set_session_nonce(self.security_policy(), server_nonce)
    }

    fn set_session_nonce(
        &self,
        security_policy: SecurityPolicy,
        nonce: &ByteString,
    ) -> Result<(), Error> {
        if nonce.is_null() && security_policy != SecurityPolicy::None {
            error!("Server returned a null session nonce");
            return Err(Error::new(
                StatusCode::BadNonceInvalid,
                "Server returned a null session nonce",
            ));
        }
        self.session_nonce.store(Arc::new(nonce.clone()));
        Ok(())
    }

    /// The last server nonce of the session, to use in the next ActivateSession.
    pub(crate) fn session_nonce(&self) -> ByteString {
        self.session_nonce.load().as_ref().clone()
    }

    /// Forget the session nonce, when the session is abandoned for a new one.
    pub(crate) fn clear_session_nonce(&self) {
        self.session_nonce.store(Arc::new(ByteString::null()));
        self.session_client_nonce
            .store(Arc::new(ByteString::null()));
    }

    /// What the session handshake signatures of the current session cover on this channel,
    /// apart from the server nonce. The server certificate is the one the session was
    /// created with, which is also the one the channel was opened to.
    pub(crate) fn session_signature_context(&self) -> SessionSignatureContext {
        let secure_channel = trace_read_lock!(self.secure_channel);
        SessionSignatureContext {
            server_certificate: secure_channel.remote_cert(),
            client_certificate: secure_channel.cert(),
            client_nonce: self.session_client_nonce.load().as_ref().as_ref().to_vec(),
            ..secure_channel.session_signature_context()
        }
    }

    pub(crate) fn security_policy(&self) -> SecurityPolicy {
        let secure_channel = trace_read_lock!(self.secure_channel);
        secure_channel.security_policy()
    }

    /// The ID of the secure channel, assigned by the server. It changes when the client
    /// reconnects, and is 0 while there is no channel.
    pub fn secure_channel_id(&self) -> u32 {
        trace_read_lock!(self.secure_channel).secure_channel_id()
    }

    /// The ID of the current security token, assigned by the server. It changes when the
    /// token is renewed.
    pub fn token_id(&self) -> u32 {
        trace_read_lock!(self.secure_channel).token_id()
    }

    /// Get the lifetime of the current security token in milliseconds, as revised by the
    /// server and capped at 24 hours. The token is renewed once 3/4 of it has passed.
    pub fn token_lifetime(&self) -> u32 {
        let secure_channel = trace_read_lock!(self.secure_channel);
        secure_channel.token_lifetime()
    }

    /// Get the target endpoint of the secure channel.
    pub fn endpoint_info(&self) -> &EndpointInfo {
        &self.endpoint_info
    }

    /// Get the current global encoding context in use by this channel.
    pub fn encoding_context(&self) -> &RwLock<ContextOwned> {
        &self.encoding_context
    }

    /// Set the active authentication token for this channel.
    pub fn set_auth_token(&self, token: NodeId) {
        self.state.set_auth_token(token);
    }

    pub(crate) fn read_own_private_key(&self) -> Option<PrivateKey> {
        self.certificate_store
            .read_own_pkey(opcua_crypto::ApplicationCertificateKind::RSA)
            .ok()
    }

    pub(crate) fn read_own_certificate(&self) -> Option<X509> {
        self.certificate_store
            .read_own_cert(opcua_crypto::ApplicationCertificateKind::RSA)
            .ok()
    }

    pub(crate) fn certificate_store(&self) -> &CertificateStore {
        &self.certificate_store
    }
}

impl AsyncSecureChannel {
    /// Create a new client secure channel.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        certificate_store: Arc<CertificateStore>,
        endpoint_info: EndpointInfo,
        session_retry_policy: SessionRetryPolicy,
        ignore_clock_skew: bool,
        auth_token: Arc<ArcSwap<NodeId>>,
        transport_config: TransportConfiguration,
        channel_lifetime: u32,
        encoding_context: Arc<RwLock<ContextOwned>>,
    ) -> Self {
        let secure_channel = Arc::new(RwLock::new(SecureChannel::new(
            certificate_store.clone(),
            SecureChannelRole::Client,
            encoding_context.clone(),
        )));

        Self {
            transport_config,
            issue_channel_lock: tokio::sync::Mutex::new(None),
            state: Arc::new(SecureChannelState::new(
                ignore_clock_skew,
                secure_channel.clone(),
                auth_token,
            )),
            endpoint_info,
            secure_channel,
            certificate_store,
            session_retry_policy,
            request_send: Default::default(),
            channel_lifetime,
            encoding_context,
            session_nonce: ArcSwap::from_pointee(ByteString::null()),
            session_client_nonce: ArcSwap::from_pointee(ByteString::null()),
        }
    }

    /// Renew the security token now, without waiting for 3/4 of its lifetime to pass,
    /// for example to rotate the channel keys.
    pub async fn renew_security_token(&self) -> Result<(), Error> {
        let Some(send) = self.request_send.load().as_deref().cloned() else {
            return Err(Error::new(
                StatusCode::BadNotConnected,
                "Unable to renew the security token, transport is not connected",
            ));
        };
        self.renew_secure_channel(send, true)
            .instrument(debug_span!("Renewing security token"))
            .await
    }

    /// Renew the security token if it is due, or always if `force` is set.
    async fn renew_secure_channel(
        &self,
        send: Sender<OutgoingMessage>,
        force: bool,
    ) -> Result<(), Error> {
        // Grab the lock, then check again whether we should renew the secure channel,
        // this avoids renewing it multiple times if the client sends many requests in quick
        // succession.
        // Also, if the channel is currently being renewed, we need to wait for the new security token.
        //
        // A renewal needs to block any outgoing messages until its done, to guarantee the
        // token is renewed before any other messages start sending. However since the
        // future driving this call is owned by the user, it might be dropped at any time.
        // To avoid re-issuing a renewal request while the other is in-flight, store
        // the pending renewal in the guard and await that if it's present after
        // the lock is taken.
        let mut guard = self.issue_channel_lock.lock().await;

        // Finish a renewal left behind by a dropped caller before deciding whether another is
        // needed. Its result is not this caller's: if it failed, the token still needs renewing
        // and the check below starts a new renewal. This also discards a renewal left over from a
        // previous connection, which fails as soon as it's polled.
        if let Some(pending) = guard.as_mut() {
            let res = pending.await;
            *guard = None;
            if let Err(e) = res {
                debug!("An earlier secure channel renewal failed: {e}");
            }
        }

        let should_renew_security_token = force || {
            let secure_channel = trace_read_lock!(self.secure_channel);
            secure_channel.should_renew_security_token()
        };
        if !should_renew_security_token {
            return Ok(());
        }

        let request = self.state.begin_issue_or_renew_secure_channel(
            SecurityTokenRequestType::Renew,
            self.channel_lifetime,
            Duration::from_secs(30),
            send,
        );
        let res = guard.insert(request.send().boxed()).await;
        // Polling the finished future again would panic.
        *guard = None;

        let resp = res?;
        if !matches!(resp, ResponseMessage::OpenSecureChannel(_)) {
            return Err(process_unexpected_response(resp));
        }
        Ok(())
    }

    /// Send a message on the secure channel, and wait for a response.
    pub async fn send(
        &self,
        request: impl Into<RequestMessage>,
        timeout: Duration,
    ) -> Result<ResponseMessage, Error> {
        let sender = self.request_send.load().as_deref().cloned();
        let Some(send) = sender else {
            return Err(Error::new(
                StatusCode::BadNotConnected,
                "Unable to send request, transport is not connected",
            ));
        };

        let should_renew_security_token = {
            let secure_channel = trace_read_lock!(self.secure_channel);
            secure_channel.should_renew_security_token()
        };

        if should_renew_security_token {
            self.renew_secure_channel(send.clone(), false)
                .instrument(debug_span!("Renewing security token"))
                .await?;
        }

        Request::new(request, send, timeout)
            .send()
            .in_current_span()
            .await
    }

    /// Attempt to establish a connection using this channel, returning an event loop
    /// for polling the connection.
    pub async fn connect<T: Connector>(
        &self,
        connector: &T,
    ) -> Result<SecureChannelEventLoop<T::Transport>, Error> {
        self.request_send.store(None);
        let mut backoff = self.session_retry_policy.new_backoff();
        loop {
            match self.connect_no_retry(connector).await {
                Ok(event_loop) => {
                    break Ok(event_loop);
                }
                Err(s) => {
                    let Some(delay) = backoff.next() else {
                        break Err(s);
                    };

                    tokio::time::sleep(delay).await
                }
            }
        }
    }

    /// Connect to the server without attempting to retry if it fails.
    pub async fn connect_no_retry<T: Connector>(
        &self,
        connector: &T,
    ) -> Result<SecureChannelEventLoop<T::Transport>, Error> {
        {
            let mut secure_channel = trace_write_lock!(self.secure_channel);
            secure_channel.clear_security_token();
        }

        let (mut transport, send) = self.create_transport(connector).await?;

        let request = self.state.begin_issue_or_renew_secure_channel(
            SecurityTokenRequestType::Issue,
            self.channel_lifetime,
            Duration::from_secs(30),
            send.clone(),
        );

        let request_fut = request
            .send()
            .instrument(debug_span!("Create a secure channel"));
        tokio::pin!(request_fut);

        // Temporarily poll the transport task while we're waiting for a response.
        let resp = loop {
            tokio::select! {
                r = &mut request_fut => break r?,
                r = transport.poll() => {
                    if let TransportPollResult::Closed(e) = r {
                        return Err(Error::new(e, "Transport closed unexpectedly"));
                    }
                }
            }
        };

        self.request_send.store(Some(Arc::new(send)));
        if !matches!(resp, ResponseMessage::OpenSecureChannel(_)) {
            return Err(process_unexpected_response(resp));
        }

        Ok(SecureChannelEventLoop { transport })
    }

    async fn create_transport<T: Connector>(
        &self,
        connector: &T,
    ) -> Result<(T::Transport, tokio::sync::mpsc::Sender<OutgoingMessage>), Error> {
        debug!("Connect");
        let security_policy =
            SecurityPolicy::from_str(self.endpoint_info.endpoint.security_policy_uri.as_ref())
                .map_err(|_| {
                    Error::new(
                        StatusCode::BadSecurityPolicyRejected,
                        "Unknown security policy",
                    )
                })?;

        if security_policy == SecurityPolicy::Unknown {
            error!(
                "connect, security policy \"{}\" is unknown",
                self.endpoint_info.endpoint.security_policy_uri.as_ref()
            );
            Err(Error::new(
                StatusCode::BadSecurityPolicyRejected,
                format!(
                    "security policy \"{}\" is unknown",
                    self.endpoint_info.endpoint.security_policy_uri
                ),
            ))
        } else {
            let (cert, key) = {
                (
                    self.certificate_store
                        .read_own_cert(opcua_crypto::ApplicationCertificateKind::RSA)
                        .ok(),
                    self.certificate_store
                        .read_own_pkey(opcua_crypto::ApplicationCertificateKind::RSA)
                        .ok(),
                )
            };

            {
                let mut secure_channel = trace_write_lock!(self.secure_channel);
                secure_channel.set_private_key(key);
                secure_channel.set_cert(cert);
                secure_channel.set_security_policy(security_policy);
                secure_channel.set_security_mode(self.endpoint_info.endpoint.security_mode);
                secure_channel.set_remote_cert_from_byte_string(
                    &self.endpoint_info.endpoint.server_certificate,
                )?;
                debug!("Security policy = {:?}", security_policy);
                debug!(
                    "Security mode = {:?}",
                    self.endpoint_info.endpoint.security_mode
                );
            }

            let (send, recv) = tokio::sync::mpsc::channel(MAX_INFLIGHT_MESSAGES);
            let transport = connector
                .connect(self.state.clone(), recv, self.transport_config.clone())
                .await?;

            Ok((transport, send))
        }
    }

    /// Close the secure channel, optionally wait for the channel to close.
    pub async fn close_channel(&self) {
        let msg = CloseSecureChannelRequest {
            request_header: self.state.make_request_header(Duration::from_secs(60)),
        };

        let sender = self.request_send.load().as_deref().cloned();
        let request = sender.map(|s| Request::new(msg, s, Duration::from_secs(60)));

        // Instruct the channel to not attempt to reopen.
        if let Some(request) = request {
            if let Err(e) = request
                .send_no_response()
                .instrument(debug_span!("Sending close channel message"))
                .await
            {
                error!("Failed to send disconnect message, queue full: {e}");
            }
        }
    }
}
