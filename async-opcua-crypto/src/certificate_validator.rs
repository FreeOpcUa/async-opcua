// OPCUA for Rust
// SPDX-License-Identifier: MPL-2.0

//! Pluggable validation of the certificates presented by a remote peer.
//!
//! By default a [`CertificateStore`](crate::CertificateStore) decides whether a certificate is
//! trusted by looking in its `trusted` and `rejected` directories. A [`CertificateValidator`],
//! set with [`CertificateStoreConfig::certificate_validator`](crate::CertificateStoreConfig::certificate_validator),
//! replaces that lookup with arbitrary code, which makes it possible to pin certificates, consult
//! a database, or run without a file system at all.

use opcua_types::Error;

use crate::{SecurityPolicy, X509};

/// What a certificate that is being validated is about to be used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CertificateUsage {
    /// The certificate belongs to the peer of a secured channel or a session on a secured
    /// channel.
    SecureChannel,
    /// The channel is unsecured, and a user token secret (a password or an issued token) is about
    /// to be encrypted to this certificate, as required by OPC UA Part 4, 7.41.
    UserTokenEncryption,
    /// The channel is unsecured, and the client is about to sign over this certificate to prove
    /// possession of the private key of an X509 user identity token.
    UserTokenSignature,
}

/// Information about the context in which a certificate is validated.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct CertificateValidationContext<'a> {
    /// The security policy the certificate will be used with.
    pub security_policy: SecurityPolicy,
    /// The hostname the certificate is expected to be valid for, if known.
    pub hostname: Option<&'a str>,
    /// The application URI the certificate is expected to carry, if known.
    pub application_uri: Option<&'a str>,
    /// What the certificate is about to be used for.
    pub usage: CertificateUsage,
}

impl<'a> CertificateValidationContext<'a> {
    /// Create a new context with no expected hostname or application URI.
    pub fn new(security_policy: SecurityPolicy, usage: CertificateUsage) -> Self {
        Self {
            security_policy,
            hostname: None,
            application_uri: None,
            usage,
        }
    }

    /// Set the hostname the certificate is expected to be valid for.
    pub fn with_hostname(mut self, hostname: Option<&'a str>) -> Self {
        self.hostname = hostname;
        self
    }

    /// Set the application URI the certificate is expected to carry.
    pub fn with_application_uri(mut self, application_uri: Option<&'a str>) -> Self {
        self.application_uri = application_uri;
        self
    }
}

/// Decides whether the certificate of a remote peer is trusted.
///
/// When a validator is set on a [`CertificateStore`](crate::CertificateStore), it replaces the
/// lookup in the `trusted` and `rejected` directories entirely: no directory is read or written,
/// and the `verify`, `check_time` and `trust_unknown` settings of the
/// [`CertificateStoreConfig`](crate::CertificateStoreConfig) are not applied. The key length of the certificate is still checked against the security policy before
/// the validator is called.
///
/// The validator is called synchronously from the validation path, so it must be fast and must not
/// block. It should return the most precise status code available, for example
/// `BadCertificateUntrusted` or `BadCertificateTimeInvalid`, since that is what is reported to the
/// caller. [`X509::is_time_valid`], [`X509::is_hostname_valid`] and
/// [`X509::is_application_uri_valid`] can be used as building blocks.
///
/// Any closure with the signature of [`CertificateValidator::validate`] is a validator.
pub trait CertificateValidator: Send + Sync {
    /// Validate `certificate`. Return `Ok(())` to trust it, or an error carrying the status code
    /// describing why it is not.
    fn validate(
        &self,
        certificate: &X509,
        context: &CertificateValidationContext<'_>,
    ) -> Result<(), Error>;
}

impl<F> CertificateValidator for F
where
    F: Fn(&X509, &CertificateValidationContext<'_>) -> Result<(), Error> + Send + Sync,
{
    fn validate(
        &self,
        certificate: &X509,
        context: &CertificateValidationContext<'_>,
    ) -> Result<(), Error> {
        self(certificate, context)
    }
}
