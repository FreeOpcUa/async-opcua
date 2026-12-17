// OPCUA for Rust
// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2017-2024 Adam Lock

//! The certificate store holds and retrieves private keys and certificates from disk. It is responsible
//! for checking certificates supplied by the remote end to see if they are valid and trusted or not.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use chrono::Utc;
use opcua_types::Error;
use tracing::{debug, error, info, trace, warn};

use opcua_types::status_code::StatusCode;

use crate::{
    certificate_validator::{CertificateValidationContext, CertificateValidator},
    PrivateKey,
};

use super::{
    security_policy::SecurityPolicy,
    x509::{X509Data, X509},
};

/// Default path to the applications own certificate
const OWN_CERTIFICATE_PATH: &str = "own/cert.der";
/// Default path to the applications own private key
const OWN_PRIVATE_KEY_PATH: &str = "private/private.pem";
/// The directory holding trusted certificates
const TRUSTED_CERTS_DIR: &str = "trusted";
/// The directory holding rejected certificates
const REJECTED_CERTS_DIR: &str = "rejected";
/// How long a trusted/rejected folder is assumed to remain full after
/// it was found to be full, before it is counted again.
const FULL_FOLDER_RECHECK_INTERVAL: Duration = Duration::from_secs(60);

/// Tracks whether a certificate folder was recently found to be full,
/// so that we don't need to count its contents on every attempt to store
/// a certificate while it is full.
#[derive(Default)]
struct FolderCapacity {
    full_until: Mutex<Option<Instant>>,
}

impl FolderCapacity {
    fn is_known_full(&self) -> bool {
        let full_until = self.full_until.lock().unwrap_or_else(|e| e.into_inner());
        full_until.is_some_and(|t| Instant::now() < t)
    }

    fn mark_full(&self) {
        let mut full_until = self.full_until.lock().unwrap_or_else(|e| e.into_inner());
        *full_until = Some(Instant::now() + FULL_FOLDER_RECHECK_INTERVAL);
    }
}

/// Application certificate kind.
///
/// ECC requires a separate certificate for each security policy,
/// so an application that supports ECC might need multiple certificates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ApplicationCertificateKind {
    /// RSA-based policies.
    RSA,
}

/// Info about the path to an application certificate and key.
#[derive(Debug, Clone)]
pub struct CertificatePath {
    /// Location of the public certificate.
    pub certificate: PathBuf,
    /// Location of the private key.
    pub private_key: PathBuf,
}

/// Shared handle to a [`CertificateValidator`], so that the config can stay `Debug` and `Clone`.
#[derive(Clone)]
struct ValidatorHandle(Arc<dyn CertificateValidator>);

impl std::fmt::Debug for ValidatorHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CertificateValidator")
    }
}

/// Configuration for the certificate store.
#[derive(Debug, Clone)]
pub struct CertificateStoreConfig {
    check_time: bool,
    verify: bool,

    trust_unknown: bool,

    max_rejected: Option<usize>,

    max_trusted: Option<usize>,
    own_certificates: HashMap<ApplicationCertificateKind, CertificatePath>,
    validator: Option<ValidatorHandle>,
}

impl CertificateStoreConfig {
    /// Timestamps of the cert are normally checked on the cert to ensure it cannot be used before
    /// or after its limits, but this check can be disabled.
    pub fn check_time(mut self, check_time: bool) -> Self {
        self.check_time = check_time;
        self
    }
    /// This option lets you skip additional certificate validations (e.g. hostname, application
    /// uri and the not before / after values). Certificates are always checked to see if they are
    /// trusted and have a valid key length.
    pub fn verify(mut self, verify: bool) -> Self {
        self.verify = verify;
        self
    }
    /// Ordinarily an unknown cert will be dropped into the rejected folder, but it can be dropped
    /// into the trusted folder if this flag is set. Certs in the trusted folder must still pass
    /// validity checks.
    pub fn trust_unknown(mut self, trust_unknown: bool) -> Self {
        self.trust_unknown = trust_unknown;
        self
    }
    /// Maximum number of rejected certificates stored. `0` means unlimited.
    ///
    /// This just counts files in the rejected directory. Once the limit is reached, new
    /// rejected certificates are still rejected, but no longer written to disk. Once the
    /// folder is found to be full, it is only re-checked periodically, so after cleaning it
    /// up it may take up to a minute before new certificates are stored again.
    pub fn max_rejected(mut self, max_rejected: usize) -> Self {
        self.max_rejected = Some(max_rejected);
        self
    }
    /// Maximum number of trusted certificates stored. `0` means unlimited.
    ///
    /// This just counts files in the trusted directory, and only limits certificates
    /// stored automatically because of `trust_unknown`. Once the limit is reached, such
    /// certificates are still accepted, but no longer written to disk. Like with
    /// `max_rejected`, a full folder is only re-checked periodically.
    pub fn max_trusted(mut self, max_trusted: usize) -> Self {
        self.max_trusted = Some(max_trusted);
        self
    }

    /// Decide in code whether the certificate of a remote peer is trusted, instead of through
    /// the `trusted` and `rejected` directories.
    ///
    /// With a validator, the validator alone decides trust and any time, hostname and
    /// application URI checks: the `verify`, `check_time` and `trust_unknown` options are not
    /// applied, and nothing is read from or written to the trusted and rejected directories.
    /// The key length of the certificate is still checked against the security policy first.
    /// See [`CertificateValidator`].
    pub fn certificate_validator(mut self, validator: Arc<dyn CertificateValidator>) -> Self {
        self.validator = Some(ValidatorHandle(validator));
        self
    }

    /// Location of application certificate relative to the PKI directory.
    pub fn certificate_path(
        mut self,
        kind: ApplicationCertificateKind,
        certificate: impl Into<PathBuf>,
        key: impl Into<PathBuf>,
    ) -> Self {
        self.own_certificates.insert(
            kind,
            CertificatePath {
                certificate: certificate.into(),
                private_key: key.into(),
            },
        );
        self
    }
}

impl Default for CertificateStoreConfig {
    fn default() -> Self {
        Self {
            check_time: true,
            verify: true,
            trust_unknown: false,
            max_rejected: Some(200),
            max_trusted: Some(200),
            own_certificates: [(
                ApplicationCertificateKind::RSA,
                CertificatePath {
                    certificate: PathBuf::from(OWN_CERTIFICATE_PATH),
                    private_key: PathBuf::from(OWN_PRIVATE_KEY_PATH),
                },
            )]
            .into_iter()
            .collect(),
            validator: None,
        }
    }
}

/// Who may access a file written by the certificate store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileAccess {
    /// Default permissions for new files.
    Default,
    /// Only the owner may read or write the file. Used for private keys.
    ///
    /// This is enforced on Unix-like platforms. On other platforms, such as Windows, the file
    /// inherits the permissions of the directory it is created in.
    OwnerOnly,
}

/// Result of checking an existing application key pair.
enum KeyPairCheck {
    /// The pair has no problems.
    Usable((X509, PrivateKey)),
    /// The pair works, but has a problem that should be fixed, such as being expired.
    Degraded((X509, PrivateKey), String),
    /// The pair cannot be used.
    Unusable(String),
}

/// Certificate store managing application and peer certificates.
pub struct CertificateStore {
    /// Path to the certificate store root. `None` for a store that touches no file system.
    pub(crate) pki_path: Option<PathBuf>,
    /// Configuration object.
    config: CertificateStoreConfig,
    /// Whether the rejected folder was recently found to be full.
    rejected_capacity: FolderCapacity,
    /// Whether the trusted folder was recently found to be full.
    trusted_capacity: FolderCapacity,
    /// Cached application key pairs, so they don't need to be read and parsed from disk
    /// every time they are used. Updated by `ensure_key_pair` and `reload`.
    own_key_pairs: RwLock<HashMap<ApplicationCertificateKind, (X509, PrivateKey)>>,
}

impl CertificateStore {
    /// Create a new certificate store with the given PKI root path and
    /// config.
    pub fn new(pki_path: &Path, config: CertificateStoreConfig) -> Self {
        if config.trust_unknown {
            warn!("Certificate store configured with trust_unknown: true. This is generally unsafe to use in production.")
        }
        Self {
            pki_path: Some(pki_path.to_owned()),
            config,
            rejected_capacity: FolderCapacity::default(),
            trusted_capacity: FolderCapacity::default(),
            own_key_pairs: RwLock::new(HashMap::new()),
        }
    }

    /// Create a certificate store with no PKI root, which never reads or writes any file.
    ///
    /// The application key pairs must be supplied with
    /// [`CertificateStore::set_own_key_pair`], and any configured certificate paths are
    /// ignored. Without a validator in the config, no certificate is trusted unless
    /// `trust_unknown` is set, in which case certificates are accepted without being stored.
    /// Certificates are never written to a rejected or trusted folder, and no key pair is
    /// ever generated.
    pub fn new_in_memory(mut config: CertificateStoreConfig) -> Self {
        config.own_certificates.clear();
        if config.trust_unknown {
            warn!("Certificate store configured with trust_unknown: true. This is generally unsafe to use in production.")
        }
        Self {
            pki_path: None,
            config,
            rejected_capacity: FolderCapacity::default(),
            trusted_capacity: FolderCapacity::default(),
            own_key_pairs: RwLock::new(HashMap::new()),
        }
    }

    /// Set the application certificate and private key of the given kind from memory.
    ///
    /// The pair is returned by [`CertificateStore::read_own_key_pair`] without reading any
    /// file. On a store with a PKI root, [`CertificateStore::reload`] and
    /// [`CertificateStore::ensure_key_pair`] replace it with the pair on disk if paths are
    /// configured for the kind.
    ///
    /// Fails if the private key does not belong to the certificate.
    pub fn set_own_key_pair(
        &self,
        kind: ApplicationCertificateKind,
        certificate: X509,
        private_key: PrivateKey,
    ) -> Result<(), String> {
        match certificate.public_key() {
            Ok(public_key) if public_key.value == private_key.to_public_key().value => {}
            Ok(_) => {
                return Err("the private key does not belong to the certificate".to_owned());
            }
            Err(e) => {
                return Err(format!(
                    "cannot read the public key of the certificate: {e}"
                ));
            }
        }
        self.set_cached_key_pair(kind, &(certificate, private_key));
        Ok(())
    }

    fn cached_key_pair(&self, kind: ApplicationCertificateKind) -> Option<(X509, PrivateKey)> {
        let pairs = self.own_key_pairs.read().unwrap_or_else(|e| e.into_inner());
        pairs.get(&kind).cloned()
    }

    fn set_cached_key_pair(&self, kind: ApplicationCertificateKind, pair: &(X509, PrivateKey)) {
        let mut pairs = self
            .own_key_pairs
            .write()
            .unwrap_or_else(|e| e.into_inner());
        pairs.insert(kind, pair.clone());
    }

    fn invalidate_cached_key_pair(&self, kind: ApplicationCertificateKind) {
        let mut pairs = self
            .own_key_pairs
            .write()
            .unwrap_or_else(|e| e.into_inner());
        pairs.remove(&kind);
    }

    fn own_key_pair_paths(
        &self,
        kind: ApplicationCertificateKind,
    ) -> Result<(PathBuf, PathBuf), String> {
        let Some(pki_path) = &self.pki_path else {
            return Err(format!(
                "No PKI root, key pair for key kind {kind:?} can only be set from memory"
            ));
        };
        let Some(path) = self.config.own_certificates.get(&kind) else {
            return Err(format!("No configured certificate for key kind {kind:?}"));
        };
        Ok((
            pki_path.join(&path.certificate),
            pki_path.join(&path.private_key),
        ))
    }

    /// Read the application key pair of the given kind from disk, bypassing the cache.
    ///
    /// Fails if the pair is unusable, for example if the key does not belong to the
    /// certificate.
    fn load_key_pair(
        &self,
        kind: ApplicationCertificateKind,
    ) -> Result<(X509, PrivateKey), String> {
        let (cert_path, key_path) = self.own_key_pair_paths(kind)?;
        match Self::check_key_pair(&cert_path, &key_path, None) {
            KeyPairCheck::Usable(pair) | KeyPairCheck::Degraded(pair, _) => Ok(pair),
            KeyPairCheck::Unusable(reason) => Err(format!(
                "Application key pair for kind {kind:?} at {} and {} is unusable: {reason}",
                cert_path.display(),
                key_path.display()
            )),
        }
    }

    /// Reload all configured application key pairs from disk.
    ///
    /// Use this after replacing the application certificate and/or private key on disk.
    /// If a key pair fails to load, the previously loaded key pair of that kind is kept,
    /// and an error is returned after attempting to reload the rest. Key pairs set from
    /// memory for a kind with no configured paths are left as they are, and this does
    /// nothing on a store with no PKI root.
    pub fn reload(&self) -> Result<(), String> {
        let mut errors = Vec::new();
        if self.pki_path.is_none() {
            return Ok(());
        }
        for kind in self.config.own_certificates.keys() {
            match self.load_key_pair(*kind) {
                Ok(pair) => self.set_cached_key_pair(*kind, &pair),
                Err(e) => {
                    error!("Failed to reload application key pair for kind {kind:?}: {e}");
                    errors.push(format!("{kind:?}: {e}"));
                }
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "Failed to reload application key pairs: {}",
                errors.join(", ")
            ))
        }
    }

    /// Get the application certificate and private key of the given kind.
    ///
    /// These are loaded from disk the first time they are requested, and then cached, unless
    /// they were set from memory with [`CertificateStore::set_own_key_pair`].
    /// Call [`CertificateStore::reload`] to pick up changes made on disk.
    pub fn read_own_key_pair(
        &self,
        kind: ApplicationCertificateKind,
    ) -> Result<(X509, PrivateKey), String> {
        if let Some(pair) = self.cached_key_pair(kind) {
            return Ok(pair);
        }
        let pair = self.load_key_pair(kind)?;
        self.set_cached_key_pair(kind, &pair);
        Ok(pair)
    }

    /// Ensure the key pair exists. If `data` is provided, this will attempt to
    /// create the pair if either the certificate or key is missing.
    ///
    /// An existing pair is checked before it is used:
    ///
    ///  - The private key must belong to the certificate, and both must be readable.
    ///    Otherwise the pair is unusable, and an error is returned.
    ///  - The certificate should not be expired, and if `application_uri` is given, the
    ///    certificate should contain it. Otherwise a warning is logged, but the pair is
    ///    still used.
    ///
    /// If `overwrite` is true and `data` is given, a pair with any of these problems is
    /// regenerated instead, as is a pair where only one of the files exists.
    ///
    /// This always reads from disk, and updates the cached key pair used by
    /// [`CertificateStore::read_own_key_pair`]. If there are no paths for the kind, because
    /// the store has no PKI root or none are configured, the key pair set with
    /// [`CertificateStore::set_own_key_pair`] is returned if there is one, and nothing is
    /// ever generated or written.
    pub fn ensure_key_pair(
        &self,
        kind: ApplicationCertificateKind,
        data: Option<impl Into<X509Data>>,
        overwrite: bool,
        application_uri: Option<&str>,
    ) -> Result<(X509, PrivateKey), String> {
        let (cert_path, key_path) = match self.own_key_pair_paths(kind) {
            Ok(paths) => paths,
            Err(e) => return self.cached_key_pair(kind).ok_or(e),
        };
        let can_regenerate = overwrite && data.is_some();

        if cert_path.exists() && key_path.exists() {
            match Self::check_key_pair(&cert_path, &key_path, application_uri) {
                KeyPairCheck::Usable(pair) => {
                    self.set_cached_key_pair(kind, &pair);
                    return Ok(pair);
                }
                KeyPairCheck::Degraded(pair, reason) => {
                    if !can_regenerate {
                        warn!(
                            "Application certificate for kind {kind:?} at {}: {reason}. \
                             Using it anyway, since overwrite is false or no certificate data was given.",
                            cert_path.display()
                        );
                        self.set_cached_key_pair(kind, &pair);
                        return Ok(pair);
                    }
                    warn!(
                        "Application certificate for kind {kind:?} at {}: {reason}. Regenerating key pair.",
                        cert_path.display()
                    );
                }
                KeyPairCheck::Unusable(reason) => {
                    if !can_regenerate {
                        self.invalidate_cached_key_pair(kind);
                        error!(
                            "Application key pair for kind {kind:?} at {} and {} is unusable: {reason}",
                            cert_path.display(),
                            key_path.display()
                        );
                        return Err(format!(
                            "Application key pair for kind {kind:?} at {} and {} is unusable: {reason}",
                            cert_path.display(),
                            key_path.display()
                        ));
                    }
                    warn!(
                        "Application key pair for kind {kind:?} at {} and {} is unusable: {reason}. Regenerating key pair.",
                        cert_path.display(),
                        key_path.display()
                    );
                }
            }
        }

        // From here on, whatever is cached no longer matches what is on disk,
        // or is about to be replaced.
        self.invalidate_cached_key_pair(kind);

        if (cert_path.exists() || key_path.exists()) && !overwrite {
            error!("Only one of application certificate or key for kind {kind:?} exists, and overwrite is false. \
                    Not creating a new key pair.");
            return Err(format!("Only one of application certificate or key for kind {kind:?} exists, and overwrite is false."));
        }

        let Some(data) = data else {
            return Err(format!(
                "Key pair for kind {kind:?} not present at {} and {}",
                cert_path.display(),
                key_path.display()
            ));
        };

        let pair =
            Self::create_certificate_and_key(kind, &data.into(), overwrite, &cert_path, &key_path)?;
        self.set_cached_key_pair(kind, &pair);
        Ok(pair)
    }

    /// Check an existing application key pair on disk.
    fn check_key_pair(
        cert_path: &Path,
        key_path: &Path,
        application_uri: Option<&str>,
    ) -> KeyPairCheck {
        let cert = match Self::read_cert(cert_path) {
            Ok(c) => c,
            Err(e) => return KeyPairCheck::Unusable(e),
        };
        let pkey = match Self::read_pkey(key_path) {
            Ok(k) => k,
            Err(e) => return KeyPairCheck::Unusable(e),
        };

        match cert.public_key() {
            Ok(public_key) if public_key.value == pkey.to_public_key().value => {}
            Ok(_) => {
                return KeyPairCheck::Unusable(
                    "the private key does not belong to the certificate".to_owned(),
                )
            }
            Err(e) => {
                return KeyPairCheck::Unusable(format!(
                    "cannot read the public key of the certificate: {e}"
                ))
            }
        }

        let mut problems = Vec::new();
        if cert.not_after().is_ok_and(|c| c < Utc::now()) {
            problems.push("the certificate is expired".to_owned());
        }
        if let Some(application_uri) = application_uri {
            if cert.is_application_uri_valid(application_uri).is_err() {
                problems.push(format!(
                    "the certificate does not contain the configured application URI {application_uri}"
                ));
            }
        }

        if problems.is_empty() {
            KeyPairCheck::Usable((cert, pkey))
        } else {
            KeyPairCheck::Degraded((cert, pkey), problems.join(", "))
        }
    }

    /// Create a certificate and key and store them at the given paths.
    pub fn create_certificate_and_key(
        kind: ApplicationCertificateKind,
        data: &X509Data,
        overwrite: bool,
        cert_path: &Path,
        key_path: &Path,
    ) -> Result<(X509, PrivateKey), String> {
        // TODO: This will need work when we implement non-RSA keys.
        let (cert, pkey) = match kind {
            ApplicationCertificateKind::RSA => X509::cert_and_pkey(data),
        }?;

        let der = cert.to_der().map_err(|e| e.to_string())?;
        Self::write_to_file(&der, cert_path, overwrite, FileAccess::Default)?;

        use rsa::pkcs8;

        let key = pkey.to_der().map_err(|e| e.to_string())?;
        let pem = key
            .to_pem("PRIVATE KEY", pkcs8::LineEnding::CR)
            .map_err(|e| e.to_string())?;
        Self::write_to_file(pem.as_bytes(), key_path, overwrite, FileAccess::OwnerOnly)?;

        Ok((cert, pkey))
    }

    /// Get the applications own certificate. See [`CertificateStore::read_own_key_pair`].
    pub fn read_own_cert(&self, kind: ApplicationCertificateKind) -> Result<X509, String> {
        self.read_own_key_pair(kind).map(|(cert, _)| cert)
    }

    /// Get the applications own private key. See [`CertificateStore::read_own_key_pair`].
    pub fn read_own_pkey(&self, kind: ApplicationCertificateKind) -> Result<PrivateKey, String> {
        self.read_own_key_pair(kind).map(|(_, pkey)| pkey)
    }

    /// Reads an X509 certificate in .def or .pem format from disk
    ///
    /// # Errors
    ///
    /// A string description of any failure
    ///
    pub fn read_cert(path: &Path) -> Result<X509, String> {
        let file = File::open(path);
        if file.is_err() {
            return Err(format!("Could not open cert file {}", path.display()));
        }

        let mut file: File = file.unwrap();
        let mut cert = Vec::new();
        let bytes_read = file.read_to_end(&mut cert);
        if bytes_read.is_err() {
            return Err(format!(
                "Could not read bytes from cert file {}",
                path.display()
            ));
        }

        let cert = match path.extension() {
            Some(v) if v == "der" => X509::from_der(&cert),
            Some(v) if v == "pem" => X509::from_pem(&cert),
            _ => return Err("Only .der and .pem certificates are supported".to_string()),
        };

        match cert {
            Err(_) => Err(format!(
                "Could not read cert from cert file {}",
                path.display()
            )),
            Ok(val) => Ok(val),
        }
    }

    /// Reads a private key from a path on disk.
    pub fn read_pkey(path: &Path) -> Result<PrivateKey, String> {
        if let Ok(pkey) = PrivateKey::read_pem_file(path) {
            return Ok(pkey);
        }

        Err(format!("Cannot read pkey from path {path:?}"))
    }

    /// Get the path to the rejected certs dir, or `None` if the store has no PKI root.
    pub fn rejected_certs_dir(&self) -> Option<PathBuf> {
        self.pki_path.as_ref().map(|p| p.join(REJECTED_CERTS_DIR))
    }

    /// Get the path to the trusted certs dir, or `None` if the store has no PKI root.
    pub fn trusted_certs_dir(&self) -> Option<PathBuf> {
        self.pki_path.as_ref().map(|p| p.join(TRUSTED_CERTS_DIR))
    }

    /// Validates the certificate according to the strictness set in the CertificateStore itself.
    /// Validation might include checking the issue time, expiration time, revocation, trust chain
    /// etc. In the first instance this function will only check if the cert is recognized
    /// and is already contained in the trusted or rejected folder.
    ///
    /// # Errors
    ///
    /// A non `Good` status code indicates a failure in the cert or in some action required in
    /// order to validate it.
    ///
    pub fn validate_application_instance_cert(
        &self,
        cert: &X509,
        security_policy: SecurityPolicy,
        hostname: Option<&str>,
        application_uri: Option<&str>,
    ) -> Result<(), Error> {
        self.validate_certificate(
            cert,
            &CertificateValidationContext::new(
                security_policy,
                crate::CertificateUsage::SecureChannel,
            )
            .with_hostname(hostname)
            .with_application_uri(application_uri),
        )
    }

    /// Validate a certificate in the given context.
    ///
    /// This is [`CertificateStore::validate_application_instance_cert`] with the use of the
    /// certificate made explicit. The key length of the certificate is always checked
    /// against the security policy first. If the config has a [`CertificateValidator`], it is
    /// then the only thing that decides whether the certificate is trusted and valid. Otherwise
    /// the trusted and rejected folders and the config options are used.
    ///
    /// # Errors
    ///
    /// A non `Good` status code indicates a failure in the cert or in some action required in
    /// order to validate it.
    pub fn validate_certificate(
        &self,
        cert: &X509,
        context: &CertificateValidationContext<'_>,
    ) -> Result<(), Error> {
        let security_policy = context.security_policy;
        let hostname = context.hostname;
        let application_uri = context.application_uri;
        let cert_file_name = Self::cert_file_name(cert);

        if let Some(validator) = &self.config.validator {
            Self::check_key_length(cert, &cert_file_name, security_policy)?;
            return validator.0.validate(cert, context);
        }

        let stored = self.check_certificate_status(&cert_file_name)?;

        if let Some(stored) = &stored {
            if !Self::ensure_cert_and_file_are_the_same(cert, stored) {
                error!("Certificate in memory does not match the one on disk {} so cert will automatically be treated as untrusted", stored.display());
                return Err(Error::new(StatusCode::BadUnexpectedError, format!("Certificate in memory does not match the one on disk {} so cert will automatically be treated as untrusted", stored.display())));
            }
        } else if !self.config.trust_unknown {
            warn!(
                "Certificate {} is unknown and untrusted, so the request will be rejected.",
                cert_file_name
            );
            if let Some(rejected_dir) = self.rejected_certs_dir() {
                let _ = self
                    .store_certificate(
                        cert,
                        &rejected_dir,
                        self.config.max_rejected,
                        &self.rejected_capacity,
                    )
                    .inspect_err(|e| warn!("Unable to store rejected certificate: {e}"));
            }
            return Err(Error::new(
                StatusCode::BadCertificateUntrusted,
                format!("Certificate {} is unknown and untrusted", cert_file_name),
            ));
        }

        Self::check_key_length(cert, &cert_file_name, security_policy)?;

        if self.config.verify {
            // Now inspect the cert not before / after values to ensure its validity
            if self.config.check_time {
                use chrono::Utc;
                let now = Utc::now();
                cert.is_time_valid(&now)?;
            }

            // Compare the hostname of the cert against the cert supplied
            if let Some(hostname) = hostname {
                cert.is_hostname_valid(hostname)?;
            }

            // Compare the application / product uri to the supplied application description
            if let Some(application_uri) = application_uri {
                cert.is_application_uri_valid(application_uri)?;
            }
        } else {
            debug!(
                "Skipping additional verifications for certificate {}",
                cert_file_name
            );
        }

        if stored.is_none() && self.config.trust_unknown {
            warn!(
                "Certificate {} is unknown but policy will store it into the trusted directory if there is space.",
                cert_file_name
            );
            if let Some(trusted_dir) = self.trusted_certs_dir() {
                let _ = self
                    .store_certificate(
                        cert,
                        &trusted_dir,
                        self.config.max_trusted,
                        &self.trusted_capacity,
                    )
                    .inspect_err(|e| warn!("Unable to store trusted certificate: {e}"));
            }
        }

        Ok(())
    }

    /// Check that the certificate is the right length for the security policy.
    fn check_key_length(
        cert: &X509,
        cert_file_name: &str,
        security_policy: SecurityPolicy,
    ) -> Result<(), Error> {
        match cert.key_length() {
            Err(_) => {
                error!("Cannot read key length from certificate {}", cert_file_name);
                Err(Error::new(
                    StatusCode::BadSecurityChecksFailed,
                    format!("Cannot read key length from certificate {}", cert_file_name),
                ))
            }
            Ok(key_length) if !security_policy.is_valid_keylength(key_length) => {
                warn!(
                    "Certificate {} has an invalid key length {} for the policy {}",
                    cert_file_name, key_length, security_policy
                );
                Err(Error::new(
                    StatusCode::BadSecurityChecksFailed,
                    format!(
                        "Certificate {} has an invalid key length {} for the policy {}",
                        cert_file_name, key_length, security_policy
                    ),
                ))
            }
            Ok(_) => Ok(()),
        }
    }

    /// Ensures that the cert provided is the same as the one specified by a path. This is a
    /// security check to stop someone from renaming a cert on disk to match another cert and
    /// somehow bypassing or subverting a check. The disk cert must exactly match the memory cert
    /// or the test is assumed to fail.
    fn ensure_cert_and_file_are_the_same(cert: &X509, cert_path: &Path) -> bool {
        if !cert_path.exists() {
            return false;
        }
        match Self::read_cert(cert_path) {
            Ok(file) => {
                // Compare the buffers
                cert.to_der().ok() == file.to_der().ok()
            }
            Err(err) => {
                trace!("Cannot read cert from disk {:?} - {}", cert_path, err);
                // No cert2 to compare to
                false
            }
        }
    }

    /// Check whether the certificate is already stored, marking it as pre-trusted
    /// or pre-rejected. A store with no PKI root has nothing stored.
    fn check_certificate_status(&self, name: &str) -> Result<Option<PathBuf>, Error> {
        let (Some(rejected_dir), Some(trusted_dir)) =
            (self.rejected_certs_dir(), self.trusted_certs_dir())
        else {
            return Ok(None);
        };
        if rejected_dir.join(name).exists() {
            warn!("Certificate {name} is untrusted because it resides in the rejected directory",);
            return Err(Error::new(
                StatusCode::BadSecurityChecksFailed,
                format!(
                    "Certificate {} is untrusted because it resides in the rejected directory",
                    name
                ),
            ));
        }

        let path = trusted_dir.join(name);
        if path.exists() {
            return Ok(Some(path));
        }

        Ok(None)
    }

    /// Store a certificate in `target_folder`.
    ///
    /// Returns `Ok(None)` if the certificate was not stored because the folder is full.
    /// This is logged here, at most once per [`FULL_FOLDER_RECHECK_INTERVAL`], so callers
    /// should not log it again.
    fn store_certificate(
        &self,
        cert: &X509,
        target_folder: &Path,
        max_count: Option<usize>,
        capacity: &FolderCapacity,
    ) -> Result<Option<PathBuf>, String> {
        let max_count = max_count.filter(|m| *m > 0);

        // While the folder is known to be full, skip all disk access. This is the
        // path an attacker flooding us with certificates will hit.
        if max_count.is_some() && capacity.is_known_full() {
            return Ok(None);
        }

        Self::ensure_dir(target_folder)?;

        if let Some(max_count) = max_count {
            let count = Self::count_files(target_folder)?;
            if count >= max_count {
                // Just refuse to store the certificate with a warning.
                // There is no other good option here. If we delete a certificate an attacker
                // can use it to bypass the rejection/trust lists, and if we store unlimited
                // certificates an attacker can flood the disk space of the server.
                // We cache the fact that the folder is full for a while, so the next attempts
                // are cheap, but it is re-checked periodically in case the folder is cleaned up.
                warn!(
                    "Certificate store at {} is full, {}/{} entries. Not storing certificates in this folder for the next {} seconds.",
                    target_folder.display(),
                    count,
                    max_count,
                    FULL_FOLDER_RECHECK_INTERVAL.as_secs()
                );
                capacity.mark_full();
                return Ok(None);
            }
        }

        let file_name = Self::cert_file_name(cert);

        let der = cert
            .to_der()
            .map_err(|e| format!("Unable to create der from certificate: {e}"))?;
        let target = target_folder.join(file_name);
        info!("Writing X509 certificate to {}", target.display());

        Self::write_to_file(&der, &target, true, FileAccess::Default)?;

        Ok(Some(target))
    }

    /// Count the regular files in `folder`. Any error while listing the folder is returned,
    /// so that callers fail closed and do not store anything.
    fn count_files(folder: &Path) -> Result<usize, String> {
        let mut count = 0;
        let entries = std::fs::read_dir(folder)
            .map_err(|e| format!("Unable to list {}: {e}", folder.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("Unable to list {}: {e}", folder.display()))?;
            // `file_type` is usually free, as it comes from the directory listing itself,
            // unlike `metadata`, which needs a `stat` for each file.
            let file_type = entry
                .file_type()
                .map_err(|e| format!("Unable to list {}: {e}", folder.display()))?;
            if file_type.is_file() {
                count += 1;
            }
        }
        Ok(count)
    }

    /// Ensure the directory exists, creating it if necessary
    ///
    /// # Errors
    ///
    /// A string description of any failure
    ///
    fn ensure_dir(path: &Path) -> Result<(), String> {
        if path.exists() {
            if !path.is_dir() {
                Err(format!("{} is not a directory ", path.display()))
            } else {
                Ok(())
            }
        } else {
            std::fs::create_dir_all(path)
                .map_err(|_| format!("Cannot make directories for {}", path.display()))
        }
    }

    /// Returns a certificate file name from the cert's issuer and thumbprint fields.
    /// File name is either "prefix - \[thumbprint\].der" or "thumbprint.der" depending on
    /// the cert's common name being empty or not
    pub fn cert_file_name(cert: &X509) -> String {
        let prefix = if let Ok(common_name) = cert.common_name() {
            common_name
                .trim()
                .to_string()
                .replace(|c: char| !c.is_alphanumeric() && c != '_' && c != '-', "_")
        } else {
            String::new()
        };
        let thumbprint = cert.thumbprint().as_hex_string();

        if !prefix.is_empty() {
            format!("{prefix} [{thumbprint}].der")
        } else {
            format!("{thumbprint}.der")
        }
    }

    /// Writes bytes to file and returns the size written, or an error reason for failure.
    ///
    /// # Errors
    ///
    /// A string description of any failure
    ///
    fn write_to_file(
        bytes: &[u8],
        file_path: &Path,
        overwrite: bool,
        access: FileAccess,
    ) -> Result<(), String> {
        if !overwrite && file_path.exists() {
            return Err(format!("File {} already exists and will not be overwritten. Enable overwrite to disable this safeguard.", file_path.display()));
        }
        if let Some(parent) = file_path.parent() {
            Self::ensure_dir(parent)?;
        }

        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        if access == FileAccess::OwnerOnly {
            use std::os::unix::fs::OpenOptionsExt;
            // Only applies if the file is created.
            options.mode(0o600);
        }
        // On other platforms, such as Windows, the file inherits the permissions of
        // the directory it is created in.
        #[cfg(not(unix))]
        let _ = access;

        let mut file = options
            .open(file_path)
            .map_err(|e| format!("Could not create file {}: {e}", file_path.display()))?;

        #[cfg(unix)]
        if access == FileAccess::OwnerOnly {
            // If an existing file was overwritten, it kept its old permissions. Restrict them
            // before writing anything to it.
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| {
                    format!(
                        "Could not restrict permissions of file {}: {e}",
                        file_path.display()
                    )
                })?;
        }

        file.write_all(bytes)
            .map_err(|e| format!("Could not write bytes to file {}: {e}", file_path.display()))
    }
}
