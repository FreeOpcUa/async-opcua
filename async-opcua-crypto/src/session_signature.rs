//! The data signed in the CreateSession and ActivateSession handshake, see OPC UA Part 4,
//! 6.1.8.

use opcua_types::{Error, MessageSecurityMode, StatusCode};

use crate::{SecurityPolicy, X509};

/// Components for signatures exchanged in CreateSession and ActivateSession,
/// except the server nonce which changes with each session re-activation.
///
/// What the signatures exchanged in CreateSession and ActivateSession cover, apart from the
/// server nonce, which changes with every ActivateSession.
///
/// Policies with the secure channel enhancements bind the signatures to the secure channel
/// they are sent on (Part 4, Table 101), so a session cannot be relayed through another
/// channel. Other policies sign only a certificate and a nonce (Part 4, Table 102).
#[derive(Debug, Clone, Default)]
pub struct SessionSignatureContext {
    /// The ChannelThumbprint of the secure channel, the signature of the first
    /// OpenSecureChannel response. Empty if the channel has none.
    pub channel_thumbprint: Vec<u8>,
    /// The certificate the server uses on the secure channel.
    pub server_channel_certificate: Option<X509>,
    /// The certificate the client uses on the secure channel.
    pub client_channel_certificate: Option<X509>,
    /// The security mode of the secure channel.
    pub security_mode: MessageSecurityMode,
    /// The server application certificate, from the CreateSession response.
    pub server_certificate: Option<X509>,
    /// The client application certificate, from the CreateSession request.
    pub client_certificate: Option<X509>,
    /// The client nonce from the CreateSession request.
    pub client_nonce: Vec<u8>,
}

impl SessionSignatureContext {
    /// The data the server signs in the CreateSession response, with its application
    /// certificate.
    pub fn server_signature_data(
        &self,
        security_policy: SecurityPolicy,
        server_nonce: &[u8],
    ) -> Result<Vec<u8>, Error> {
        if security_policy.secure_channel_enhancements() {
            Ok([
                &self.channel_thumbprint,
                &self.client_nonce,
                &hash(security_policy, self.server_channel_certificate.as_ref())?,
                &hash(security_policy, self.client_channel_certificate.as_ref())?,
                server_nonce,
            ]
            .concat())
        } else {
            let client_certificate = required(&self.client_certificate, "client")?;
            Ok([
                client_certificate.as_byte_string().as_ref(),
                &self.client_nonce,
            ]
            .concat())
        }
    }

    /// The data the client signs in an ActivateSession request, with its application
    /// certificate. `server_nonce` is the last one the server returned.
    pub fn client_signature_data(
        &self,
        security_policy: SecurityPolicy,
        server_nonce: &[u8],
    ) -> Result<Vec<u8>, Error> {
        if security_policy.secure_channel_enhancements() {
            Ok([
                &self.channel_thumbprint,
                server_nonce,
                &hash(security_policy, self.server_certificate.as_ref())?,
                &hash(security_policy, self.server_channel_certificate.as_ref())?,
                &hash(security_policy, self.client_channel_certificate.as_ref())?,
                &self.client_nonce,
            ]
            .concat())
        } else {
            let server_certificate = required(&self.server_certificate, "server")?;
            Ok([server_certificate.as_byte_string().as_ref(), server_nonce].concat())
        }
    }

    /// The data the client signs for an X509 user identity token, with the user's
    /// certificate. `token_security_policy` is the security policy of the user token
    /// policy, or of the endpoint if the token policy names none.
    pub fn user_token_signature_data(
        &self,
        token_security_policy: SecurityPolicy,
        server_nonce: &[u8],
    ) -> Result<Vec<u8>, Error> {
        if !token_security_policy.secure_channel_enhancements() {
            let server_certificate = required(&self.server_certificate, "server")?;
            return Ok([server_certificate.as_byte_string().as_ref(), server_nonce].concat());
        }
        let server_certificate = hash(token_security_policy, self.server_certificate.as_ref())?;
        if self.security_mode == MessageSecurityMode::None {
            // Without a secure channel there is nothing to bind to.
            return Ok([server_nonce, &server_certificate, &self.client_nonce].concat());
        }
        Ok([
            &self.channel_thumbprint,
            server_nonce,
            &server_certificate,
            &hash(
                token_security_policy,
                self.server_channel_certificate.as_ref(),
            )?,
            &hash(token_security_policy, self.client_certificate.as_ref())?,
            &hash(
                token_security_policy,
                self.client_channel_certificate.as_ref(),
            )?,
            &self.client_nonce,
        ]
        .concat())
    }
}

/// HASH() from Part 4, 6.1.8: the certificate hashed with the policy's
/// CertificateThumbprintAlgorithm, or nothing if there is no certificate.
fn hash(security_policy: SecurityPolicy, certificate: Option<&X509>) -> Result<Vec<u8>, Error> {
    match certificate {
        Some(certificate) => {
            security_policy.certificate_thumbprint(certificate.as_byte_string().as_ref())
        }
        None => Ok(Vec::new()),
    }
}

fn required<'a>(certificate: &'a Option<X509>, side: &str) -> Result<&'a X509, Error> {
    certificate.as_ref().ok_or_else(|| {
        Error::new(
            StatusCode::BadCertificateInvalid,
            format!("Cannot compute the session signature without the {side} certificate"),
        )
    })
}
