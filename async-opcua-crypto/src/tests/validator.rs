use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};

use opcua_types::{Error, StatusCode};

use crate::{
    tests::{
        make_certificate_store, make_test_cert_1024, make_test_cert_2048, APPLICATION_HOSTNAME,
        APPLICATION_URI,
    },
    ApplicationCertificateKind, CertificateStore, CertificateStoreConfig, CertificateUsage,
    CertificateValidationContext, CertificateValidator, SecurityPolicy, X509,
};

fn in_memory_store_with(config: CertificateStoreConfig) -> (CertificateStore, X509) {
    let (cert, key) = make_test_cert_2048();
    let store = CertificateStore::new_in_memory(config);
    store
        .set_own_key_pair(ApplicationCertificateKind::RSA, cert.clone(), key)
        .unwrap();
    (store, cert)
}

fn in_memory_store() -> (CertificateStore, X509) {
    in_memory_store_with(CertificateStoreConfig::default())
}

fn validator(
    f: impl Fn(&X509, &CertificateValidationContext<'_>) -> Result<(), Error> + Send + Sync + 'static,
) -> Arc<dyn CertificateValidator> {
    Arc::new(f)
}

fn context(usage: CertificateUsage) -> CertificateValidationContext<'static> {
    CertificateValidationContext::new(SecurityPolicy::Basic256Sha256, usage)
}

const RSA: ApplicationCertificateKind = ApplicationCertificateKind::RSA;

#[test]
fn in_memory_store_returns_seeded_key_pair_without_files() {
    let (store, cert) = in_memory_store();
    assert_eq!(
        store.read_own_cert(RSA).unwrap().to_der().unwrap(),
        cert.to_der().unwrap()
    );
    assert!(store.read_own_pkey(RSA).is_ok());
    assert!(store.read_own_key_pair(RSA).is_ok());

    // Reloading and ensuring do not touch anything, and keep the seeded pair.
    store.reload().unwrap();
    let (ensured, _) = store
        .ensure_key_pair(RSA, Some(crate::X509Data::sample_cert()), true, None)
        .unwrap();
    assert_eq!(ensured.to_der().unwrap(), cert.to_der().unwrap());
}

#[test]
fn in_memory_store_without_seed_does_not_generate() {
    let store = CertificateStore::new_in_memory(CertificateStoreConfig::default());
    assert!(store.read_own_key_pair(RSA).is_err());
    assert!(store
        .ensure_key_pair(RSA, Some(crate::X509Data::sample_cert()), true, None)
        .is_err());
    assert!(store.read_own_key_pair(RSA).is_err());
}

#[test]
fn seeding_rejects_mismatched_key() {
    let (cert, _) = make_test_cert_2048();
    let (_, other_key) = make_test_cert_2048();
    let store = CertificateStore::new_in_memory(CertificateStoreConfig::default());
    assert!(store.set_own_key_pair(RSA, cert, other_key).is_err());
    assert!(store.read_own_key_pair(RSA).is_err());
}

#[test]
fn in_memory_store_without_validator_rejects_unknown() {
    let (store, _) = in_memory_store();
    let (other, _) = make_test_cert_2048();
    let err = store
        .validate_certificate(&other, &context(CertificateUsage::SecureChannel))
        .unwrap_err();
    assert_eq!(err.status(), StatusCode::BadCertificateUntrusted);

    let (store, _) = in_memory_store_with(CertificateStoreConfig::default().trust_unknown(true));
    store
        .validate_certificate(&other, &context(CertificateUsage::SecureChannel))
        .unwrap();
}

#[test]
fn seeded_pair_on_pki_store_needs_no_files() {
    let (tmp_dir, store) = make_certificate_store();
    let (cert, key) = make_test_cert_2048();
    store.set_own_key_pair(RSA, cert.clone(), key).unwrap();
    assert_eq!(
        store.read_own_cert(RSA).unwrap().to_der().unwrap(),
        cert.to_der().unwrap()
    );
    assert!(!tmp_dir.path().join("own").exists());
    assert!(!tmp_dir.path().join("private").exists());
}

fn in_memory_store_with_validator(validator: Arc<dyn CertificateValidator>) -> CertificateStore {
    in_memory_store_with(CertificateStoreConfig::default().certificate_validator(validator)).0
}

#[test]
fn validator_receives_context() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_inner = seen.clone();
    let store = in_memory_store_with_validator(validator(move |cert, ctx| {
        seen_inner.lock().unwrap().push((
            cert.sha256_fingerprint(),
            ctx.security_policy,
            ctx.hostname.map(str::to_owned),
            ctx.application_uri.map(str::to_owned),
            ctx.usage,
        ));
        Ok(())
    }));
    let (other, _) = make_test_cert_2048();
    let ctx = context(CertificateUsage::UserTokenEncryption)
        .with_hostname(Some(APPLICATION_HOSTNAME))
        .with_application_uri(Some(APPLICATION_URI));
    store.validate_certificate(&other, &ctx).unwrap();

    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, other.sha256_fingerprint());
    assert_eq!(seen[0].1, SecurityPolicy::Basic256Sha256);
    assert_eq!(seen[0].2.as_deref(), Some(APPLICATION_HOSTNAME));
    assert_eq!(seen[0].3.as_deref(), Some(APPLICATION_URI));
    assert_eq!(seen[0].4, CertificateUsage::UserTokenEncryption);
}

#[test]
fn validator_bypasses_pki_dirs() {
    let tmp_dir = tempdir::TempDir::new("pki").unwrap();
    let store = CertificateStore::new(
        tmp_dir.path(),
        CertificateStoreConfig::default().certificate_validator(validator(|_, _| Ok(()))),
    );
    let (other, _) = make_test_cert_2048();
    store
        .validate_certificate(&other, &context(CertificateUsage::SecureChannel))
        .unwrap();
    assert_eq!(std::fs::read_dir(tmp_dir.path()).unwrap().count(), 0);
}

#[test]
fn validator_error_is_returned() {
    let store = in_memory_store_with_validator(validator(|_, _| {
        Err(Error::new(StatusCode::BadCertificateTimeInvalid, "expired"))
    }));
    let (other, _) = make_test_cert_2048();
    let err = store
        .validate_certificate(&other, &context(CertificateUsage::SecureChannel))
        .unwrap_err();
    assert_eq!(err.status(), StatusCode::BadCertificateTimeInvalid);
}

#[test]
fn key_length_enforced_with_validator() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_inner = calls.clone();
    let store = in_memory_store_with_validator(validator(move |_, _| {
        calls_inner.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }));
    let (weak, _) = make_test_cert_1024();
    let err = store
        .validate_certificate(&weak, &context(CertificateUsage::SecureChannel))
        .unwrap_err();
    assert_eq!(err.status(), StatusCode::BadSecurityChecksFailed);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn legacy_validate_passes_secure_channel_usage() {
    let seen = Arc::new(Mutex::new(None));
    let seen_inner = seen.clone();
    let store = in_memory_store_with_validator(validator(move |_, ctx| {
        *seen_inner.lock().unwrap() = Some((ctx.usage, ctx.hostname.map(str::to_owned)));
        Ok(())
    }));
    let (other, _) = make_test_cert_2048();
    store
        .validate_application_instance_cert(
            &other,
            SecurityPolicy::Basic256Sha256,
            Some(APPLICATION_HOSTNAME),
            None,
        )
        .unwrap();
    assert_eq!(
        *seen.lock().unwrap(),
        Some((
            CertificateUsage::SecureChannel,
            Some(APPLICATION_HOSTNAME.to_owned())
        ))
    );
}

#[test]
fn sha256_fingerprint_known_value() {
    let der = include_bytes!("test_data/sample_cert.der");
    let cert = X509::from_der(der).unwrap();
    let expected = "4c68288512166580dd8286d9bf25a8d0f905314b5e45b071e718aa5d52c47c09";
    let actual: String = cert
        .sha256_fingerprint()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(actual, expected);
}

#[test]
fn path_getters_none_without_pki_root() {
    let (store, _) = in_memory_store();
    assert!(store.trusted_certs_dir().is_none());
    assert!(store.rejected_certs_dir().is_none());

    let (_tmp, pki) = make_certificate_store();
    assert!(pki.trusted_certs_dir().is_some());
    assert!(pki.rejected_certs_dir().is_some());
}
