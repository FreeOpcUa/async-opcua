# Changelog

## Next Release

Adds the `RSA-DH-AesGcm` security policy, the first policy with authenticated encryption (AEAD). Much of the groundwork, like Diffie-Hellman key exchange, HKDF key derivation and the secure channel enhancements, will be reused by the ECC policies.

### Common

#### Added

 - Add the `RSA-DH-AesGcm` security policy (`SecurityPolicy::RsaDhAesGcm`): finite field Diffie-Hellman key exchange with the ffdhe3072 group, HKDF-SHA256 key derivation and AES-128-GCM authenticated encryption.
 - Implement the secure channel enhancements required by the RSA-DH policies (OPC UA Part 4, 6.1.8 and Part 6, 6.7.5 and 6.8.1):
   - The first OpenSecureChannel response also signs the request's signature, and its signature becomes the channel thumbprint.
   - Renewals chain the secret the current keys were derived from into the new keys.
   - CreateSession and ActivateSession signatures, including X509 user token signatures, cover the channel thumbprint, the certificates and both nonces. A signature made for one channel is rejected on another.
   - `SignatureData.algorithm` is left empty, and ignored when verifying.
 - Add `SessionSignatureContext`, which builds the data signed in the session handshake, and `SecureChannel::channel_thumbprint` and `SecureChannel::session_signature_context`.
 - Add `SecurityPolicy::secure_channel_enhancements` and `SecurityPolicy::certificate_thumbprint`.
 - Add `ChainedSecret`, for enhancement 2, chaining secrets.

#### Changed

 - **Breaking:** `create_signature_data` and `verify_signature_data` take the data to sign, instead of a certificate and a nonce. See `SessionSignatureContext`.
 - **Breaking:** `verify_x509_identity_token` takes a `SessionSignatureContext` instead of the server certificate.
 - **Breaking:** `KeyExchange::derive_keypair` takes a `&mut ChainedSecret`.
 - **Breaking:** `AesKey` is renamed to `SymmetricKey`, and `AesDerivedKeys` to `SymmetricKeys`.
 - **Breaking:** Rework of the message security methods:
   - `SecurityPolicy::symmetric_encrypt` and `symmetric_decrypt` are replaced by `symmetric_sign_and_encrypt` and `symmetric_decrypt_and_verify`, which work on the new `EncryptionState` and `DecryptionState` with a `ChunkContext`. `symmetric_verify_signature` is replaced by `symmetric_verify`.
   - Add `SecurityPolicy::asymmetric_sign_and_encrypt` and `asymmetric_decrypt_and_verify`.
   - `SecurityPolicy::symmetric_padding_info` and `asymmetric_padding_info` return an `Option`, which is `None` for policies without padding, and `asymmetric_padding_info` takes the remote key size instead of the key.
   - `SecureChannel::apply_security` and `verify_and_remove_security` have changed signatures, and `SecureChannel::update_message_size_and_truncate` is removed.
 - **Breaking:** `SecurityPolicy::random_nonce` is removed: nonces come from the key exchange.
 - Secure channel lifetimes are now capped at `MAX_TOKEN_LIFETIME_MS`, 24 hours. This is required because AEAD policies rely on the sequence number for unique IVs, and 24 hours is low enough that a repeat sequence number is implausible.

#### Fixed

 - Fix a panic when decrypting an RSA-encrypted message whose length is not a whole number of key-sized blocks. OpenSecureChannel requests are decrypted before the sender's certificate is checked, so anyone who could reach the server could trigger it.
 - The client checks that the OpenSecureChannel response is signed by the certificate of the server the channel was opened to (Part 6, 6.7.4), for every security policy.
 - Fix a potential overflow in the secure channel token lifetime.
 - The session nonce length is independent of the secure channel nonce length. This affects both client and server.

### Client

#### Added

 - Add `AsyncSecureChannel::renew_security_token`, to renew the security token immediately, for example to rotate keys. This is primarily useful for testing, or potentially in environments without a good monotonic system clock.
 - Add `AsyncSecureChannel::secure_channel_id`, `token_id` and `token_lifetime`.

#### Fixed


### Server

#### Added

 - Add `ServerEndpoint::new_rsa_dh_aes_gcm_sign` and `new_rsa_dh_aes_gcm_sign_encrypt`.

#### Changed

 - **Breaking:** `ServerInfo::authenticate_endpoint` takes a `&SessionSignatureContext` instead of the server certificate.

#### Fixed

 - Reject a second Issue request on a connection with an already open secure channel.
 - A `CreateMonitoredItems` call that exceeds `max_monitored_items_per_sub` now creates the items that fit and fails the rest with `BadTooManyMonitoredItems` in their own result, instead of failing the whole call. This also holds when several calls on the same subscription run at the same time.

## 0.20.1 - 2026-12-21

Minor release which fixes some bugs in the 0.20 release.

### Client

#### Fixed

 - Avoid queueing acknowledgements or registering receipts for notifications received for unknown subscriptions.

### Common

#### Fixed

 - Fix parsing of `ExpandedNodeId`'s, and fix a potential panic when parsing malformed `NodeId`'s.

### Server

#### Fixed

 - Fix cleanup of monitored items for dead or removed subscriptions.
 - Fix a potential race condition causing notifications to be lost when creating monitored items and immediately publishing notifications before the items have time to land in the server subscription cache.
 - Use the exact tick time when sampling from subscriptions, instead of a timestamp slightly later.

## 0.20.0 - 2026-12-18

A large release with numerous security fixes and a few functional improvements. This contains a huge number of bug fixes, several of which are security sensitive, so updating is highly recommended.

### Client

#### Added

 - Add `ClientBuilder::application_certificate`, which holds the application certificate and private key of the client in memory. The client then neither reads nor writes any file for its own identity, and creates no PKI directories.
 - Add `ClientBuilder::certificate_validator`, which decides in code whether a server certificate is trusted, instead of the `trusted` and `rejected` directories.
 - Add `Client::new_with_certificate_store`, to create a client from a custom `CertificateStore`.
 - Improve subscription durability by correctly re-publishing missed notifications.
 - Allow pinning a request to a session, to prevent it from being sent on a different session after a reconnect.

#### Changed

 - Terminate `wait_for_connection` if the event loop stops.
 - Automatic endpoint selection now properly considers user token type.

#### Fixed

 - Validate the server certificate before signing over it for an X509 user identity token on an unsecured channel, as is already done before encrypting a username or issued token.
 - Properly ignore server certificates if connecting using an unencrypted/unsigned connection.
 - Fix bug causing the subscription loop to get stuck after `BadTooManyPublishRequests`.
 - Properly forward decoding errors to the caller, instead of just returning "Connection closed".
 - Properly restart the subscription event loop after reconnecting to the server.
 - On session shutdown, cancel any pending connection attempts.
 - Use client time instead of server time to decide when to renew a channel token.
 - Try all IPs if a hostname resolves to multiple.
 - Correctly fall back on the endpoint security policy for a user token policy without one set.
 - Reject insecure endpoints in `connect_to_best_endpoint` if `secure` is `true`.
 - Fix a theoretical panic on windows when creating the session.
 - Fix session reactivation on secured endpoints. This would fail due to an issue with the `nonce` we kept.
 - Fix a potential race condition if a send future that triggered channel renewal was dropped.

### Common

#### Added

 - Add `CertificateStore::new_in_memory` and `CertificateStore::set_own_key_pair`, for a certificate store with no PKI root that never reads or writes any file.
 - Add the `CertificateValidator` trait, `CertificateValidationContext` and `CertificateUsage`, set with `CertificateStoreConfig::certificate_validator`, and `CertificateStore::validate_certificate`.
 - Add `X509::sha256_fingerprint`.
 - Cache certificates in memory instead of reading them from disk every time. There's a public `reload` method that can be called to manually trigger reloading the certificates from disk.
 - Add a `recursive` field attribute to the encoding macros, which adds a call to the depth lock.

#### Changed

 - Breaking: `CertificateStore::trusted_certs_dir` and `rejected_certs_dir` now return `Option<PathBuf>`, which is `None` for a store with no PKI root.
 - Significant refactoring in the crypto code, some of which results in publicly visible changes. Notably, key exchange is now wrapped in a `KeyExchange` trait that is returned from the policy and mutated from the channel.
 - The certificate store may now regenerate invalid, partial, or expired certificates.
 - Logging messages in detail is now behind an environment variable, `OPCUA_TRACE_MESSAGES`.

#### Fixed

 - Enforce `max_message_size` on incoming TCP message headers. Before, this limit was partially ignored.
 - Guard against adverserial `value_rank` in `Argument`.
 - Accept full certificate chains during channel establishment, even if we just use the leaf certificate.
 - Remove unused default features on the `postcard` dependency.
 - Correctly look for the application URI in the certificate. It is the first _URI_, not necessarily the first entry.
 - Fix parsing of relative paths with namespace > 9.
 - Use proper numeric comparison for DateTime in content filters.
 - Allow comparisons between non-primitive types in content filters.
 - Fix byte_len on dynamic structures containing arrays.
 - Properly evaluate operators where one of the operands is `null` to `null` themselves, as specified by the standard.
 - Correctly reject messages of exactly 8 bytes.
 - Reject too-large messages earlier, instead of waiting until all chunks are received.
 - Take a decoding depth lock in a few more places, preventing a few possible sites of deep recursion.

#### Security
 - Update RustCrypto packages to resolve a number of reported vulnerabilities in `rsa`.
 - Swap `serde_yaml` for `yaml_serde`, since the former is deprecated.
 - More agressively sanitize certificate CN in PKI folders, to avoid malicious file names. Note that this may cause certificates to land in the rejected folder again after an update.

### Codegen

#### Added

 - Add `extra_struct_attributes` and `extra_enum_attributes` options to the `types` target, allowing custom attributes on generated types.

#### Changed

 - Generate values as their _default_ instead of just leaving them null, for non-nullable values such as numbers or enums.

### Server

#### Added
 
 - Expose the state of each reverse connection through `ServerHandle::reverse_connect_status`.
 - Expose server limits, locales, and diagnostic status from the default core node manager.
 - Add limits on the maximum number of sessions per user and per channel, as well as the total number of anonymous sessions.

#### Changed

 - Remove the internal notification queue for subscriptions. This should not result in any user-visible changes, but may fix some bugs.

#### Fixed

 - Re-check the `nonce` during session activation, preventing a potential race where a server might accidentally accept a connection it wasn't supposed to.
 - Fix issue causing the second of two close (within one sampling interval) values to be left un-sent until another message arrived.
 - Set the default monitored item filter to StatusValue, as specified by the standard.
 - Return `Variant::Empty` for rejected select clauses, instead of just skipping them entirely, so that the returned entry array is the same length as the requested array.
 - Return the public endpoint URL from GetEndpoints and FindServers.
 - Mark the correct value on monitored item queue overflow.
 - Correctly fall back on the security policy if there's no URI in a UserTokenPolicy.
 - Fix the timestamp on deferred values to actually match the time they were generated.
 - Correctly expire tokens. They were being expired way too late due to an error in a duration, and a bug in updating the token creation time.
 - Return `BadNodeIdUnknown` for missing nodes instead of `Good`, in the in-memory node managers, both on `Browse` and `CreateMonitoredItems` calls.
 - Return the current time when reading server status, even when nothing is subscribed to it.
 - Reject a number of invalid writes, we now check `AccessLevel` properly, and data types in a few more cases.
 - Accept writing an empty array to any array type.
 - Use `AccessLevel` only to restrict access to the _value_ of a node.
 - When decoding an empty array, do not set the array dimensions field.
 - Fix the order of references in `BrowseNext` calls in some cases.
 - Return `BadNotWritable` for nodes in the core namespace.
 - Properly set a continuation point on `BrowseNext` in the diagnostics node manager.
 - Set the internal next publishing time based on the previous publishing time, not the current time.
 - Correctly check certificate application URI when validating sessions.
 - Immediately evict the session if a non `ActivateSession` request is made after a `CreateSession` request, which is how the standard describes the intended behavior.
 - Fix request timeout evaluation.
 - Correctly require session transfer to be on the same user token, and to reject `Sign` connections.
 - Properly require the same policy and mode on channel renewal.
 - Verify that created channels actually match an offered endpoint.
 - Always allow connecting using a None/None channel, if only to do `GetEndpoints`.

#### Security

 - Remove unactivated sessions from the server when the connection they were created on is closed. This helps prevent a potential DoS attack.
 - Evict the oldest session when out of available sessions, following the standard. This also may help prevent DoS attacks.

## [0.19.0] - 2026-07-18

A number of smaller fixes, as well as some improvements to codegen, and the release of the `async-opcua-codegen` crate.

### Client

#### Added

 - Improved structured tracing per request.
 - Add `Session::close_on_drop()` which creates a way to have an owned guard that when dropped signals the session to close.

#### Changed

 - Most client methods now return `opcua_types::Error` instead of `StatusCode`. In some cases this will include more information about what caused the error, which might make debugging easier without relying on logging.

#### Fixed

 - Do not ack keep-alive messages.
 - Discard acknowledgements when transfering subscriptions.
 - Correctly verify certificate in CreateSession responses.
 - Correctly avoid reusing nonces for `ActivateSession` calls.

### Common

#### Fixed

 - Fixed a mismatch with the standard when decoding `Argument`.
 - Fixed our binary encoding of Guids. Turns out OPC-UA uses microsofts pseudo-LE encoding, while we were using the UUID BE encoding.

### Server

#### Fixed

 - Changed the default minimum refresh rate of the `SyncSampler` to a more reasonable value.
 - Do not resend keep-alive messages, to comply with the standard.
 - Make sure the server itself is added to its `ServerArray`.
 - Fixed a bug causing nodeset imports to fail due to missing `index_map`.

### Codegen

#### Added

 - Codegen is now released as `async-opcua-codegen` on crates.io.
 - Properly derive data type definition and base data type when creating node hierarchies from NodeSet2 files.

## [0.18.0] - 2026-02-24

Mostly bug fixes and refactoring, some of which is externally visible.

### Client

#### Fixed

 - Fix race condition when creating monitored items causing the first message to sometimes be missed.
 - Fix an error causing sequence numbers to get out of sync after a cancelled or timed out request.
 - Correctly accept values between 1 and 1024 for the initial sequence number from the server.

#### Changed

 - Refactor the internal transport representation and expose a generic `StreamTransport` and `StreamConnector` which can be used to build custom transports over OPC-UA binary.
 - The client event loop is now generic over the transport layer. Most usage should not be affected, but if you ever pass the event loop between functions you will need to change the signature.

#### Added

 - Expose `MonitoredItemMap` to make it possible to create custom subscription callbacks more easily.

### Common

#### Changed

 - Refactor crypto internals in preparation of ECC support. Unless you use the OPC-UA crypto primitives directly, this should not affect you at all.

## [0.17.1] - 2025-12-09

Fix to a critical issue in the client causing a busy-loop.

### Client

#### Fixed
 - Fixed issue causing a busy loop in the subscription event loop in the client.

## [0.17.0] - 2025-12-04

A number of important fixes, some affecting the core protocol. Improvements to codegen, support for reverse connect, and a few other features.

### Common

#### Fixed
 - Treat empty remote certificate as missing during channel establishment.
 - Treat empty as null in a few more cases. Some misbehaving clients or servers send empty values instead of null values, but we can treat them the same in a few cases.

#### Added
 - Add fallback type loader, enabled by default. This captures `ExtensionObject` payloads without a matching type loader.
 - Added `NodeIdRef` and use this in a few places that accept `NodeId`s. This lets you pass, for example, `(1, "hello")` as a node ID, instead of needing to construct an owned copy.
 - Add support for OPC-UA reverse connect.
 - Add support for environment variable expansion in config files.
 - Added a `ValueRank` type, which is convenient in both client and server applications.

### Client

#### Fixed
 - Fixed nonces created as part of CreateSession, which fixes support for SHA128 legacy encryption.
 - Correctly use `max_chunk_count` from config in the connection.
 - Fixed issue that caused a race condition during secure channel renewal.

#### Changed
 - Certain errors from the subscription event loop are now forwarded to the main event loop, meaning that subscriptions can act as a keep alive in some cases.

### Server

#### Fixed
 - Fixed issue causing the available sequence numbers sent to the client to not include the sequence number of the publish itself.

#### Added
 - Add support for OPC-UA reverse connect.

#### Changed
 - Delay notifications that arrived too early, to emulate actually sampling the data. This avoids losing information if values are reported irregularly.

### Codegen

#### Added
 - Correctly set `DefaultEncodingId` in nodeset code generation.
 - Add support for dependent nodesets during types codegen.

#### Removed
 - Removed unused functionality to load `documentation.csv` files as part of nodeset codegen.

## [0.16.0] - 2025-06-11

Various fixes and adjustments. Support for `IssuedToken` authentication and `OfType` event filters.

### Common

#### Changed
 - Improve logic for dealing with sequence numbers, and add internal support for the new kind of sequence numbers defined in recent versions of the OPC-UA standard.

#### Added
 - Added a comprehensive sample with multiple node managers to showcase more complex uses of the server SDK.
 - Option to enable lock tracing. Set the environment variable `OPCUA_TRACE_LOCKS` to enable. This can be useful for debugging deadlocks.

### Client

#### Added
 - Support for `IssuedToken` based authentication. Actually obtaining the token will require custom code.
 - Pause the publishing loop when receiving `BadNoSubscription` from the server. This typically happens due to a race-condition or an issue on the server.
 - The `OnSubscriptionNotificationCore` trait is used as a base for subscription notifications, making it possible to control, on a low-level, the exact behavior when a publish notification is received.

#### Changed
 - Ignore port when matching server endpoints, which better adheres to the standard and is in general more correct.
 - Make the subscription services stateless. This is a breaking change if you are using the low-level subscription services directly. They no longer require the session subscription state, instead assuming that the caller will correctly track state and produce publish requests.

### Server

#### Added
 - Support for `IssuedToken` based authentication, you will need to use a custom authenticator that does the necessary validation.
 - Support for the `OfType` operator in event subscriptions. This uses the `TypeTreeForUser`, so different users can see different type trees here too, like in other services.
 - Expose the `TcpConfig` and `CertificateValidation` structs in server config.

#### Fixed
 - Fixed a panic caused by updating a variable to a time _before_ the latest value while clients were subscribed to that value.
 - Fixed an issue where we would incorrectly increment subscription sequence numbers for keep-alive messages.

### Codegen

#### Changed
 - Infer namespace URIs from the schema instead of requiring them to be specified in config. This makes it easier to configure custom codegen, and is less likely to cause issues.

## [0.15.1] - 2025-04-23

Fix to a build issue in `types` when compiling with the `xml` feature but not the `json` feature,
or only `json` and not `xml`.

### Common

#### Fixed
 - Fix build of `async-opcua-types` when only one of the `json` or `xml` features are enabled.

## [0.15.0] - 2025-04-22

Further changes and polish of the library. This release adds more comprehensive support for XML and JSON encoding, fixes a few bugs, and improves the ergonomics of defining custom types on servers.

### Common

#### Added
 - Support for `StructureWithOptionalFields`
 - A common `OpcUaError` type used in a few places when parsing and building common types.
 - Support for `Unions` in encoding macros, when `Encodable/Decodable` are derived on rust enums.
 - Replace `FromXml` with `XmlEncodable` and `XmlDecodable`, adding full support for OPC-UA XML.
 - Support for XML in JSON and binary extension object payloads.
 - The `#[ua_encodable]` attribute macro, to automatically derive all the encodable traits with appropriate features.

#### Fixed
 - Fix issues related to unions in custom structs.
 - Properly clear padding in legacy encrypted token secrets.

#### Removed
 - The `console_logging` feature has been removed. You need to use a library like [env_logger](https://docs.rs/env_logger/latest/env_logger/) to enable logging instead.

### Server

#### Added
 - Implement a few more server diagnostics.

#### Fixed
 - Fix the data type of server capabilities, should be `u16`, not `u32`.
 - Make `NodeId::next_numneric` start at 1, not 0.

#### Changed
 - The simple node manager will now write values to memory if nodes are set to writable but no write callback is provided.
 - Logging now uses `tracing`. Behavior should be mostly the same, but if you want to have tracing on your server, it should now be much simpler to implement. We write tracing events to logging, so no additional action is necessary if you just want to log like before.

### Codegen

#### Added
 - Support for using `NodeSet2.xml` files for types codegen.
 - Better system for reusing XML files over different codegen targets.

#### Fixed
 - Numerous improvements to custom codegen.

#### Changed
 - Logging in `async-opcua-codegen` now uses `log`, enabled by default.

## [0.14.0] - 2025-01-22

First release of the async-opcua library. Version number picks up where this forked from opcua. This changelog is almost certainly incomplete, the library has in large part been rewritten.

### Common

#### Changed
 - The libraries are now named `async-opcua-*`. The root module is still `opcua`. Do not use this together with the old opcua library.
 - `ExtensionObject` is now stored as an extension of `dyn Any`.
 - We no longer depend on OpenSSL, all crypto is now done with pure rust crates.
 - Generated types and address space now targets OPC-UA version 1.05.
 - The library is separated into multiple crates. Most users should still just depend on the `async-opcua` crate with appropriate features.
 - A number of minor optimizations in the common comms layer.

#### Added
 - `async-opcua-xml`, a library for parsing a number of OPC-UA XML structures. Included in `async-opcua` if you enable the `xml` feature.
 - `async-opcua-macros`, a common macro library for `async-opcua`. Macros are re-exported depending on enabled features.
 - Basic support for custom structures.
 - Much more tooling around generated code, enough that it should be possible to implement a companion standard using the same tooling that generates the core address space. See [samples/custom-codegen](samples/custom-codegen).

#### Fixed
 - A number of deviations from the standard and other bugs related to generated types.
 - A few common issues in encoding, and opc/tcp.
 - Generated certificates are now fully compliant with the OPC-UA standard.

### Server

#### Changed
 - The server library is rewritten from scratch, and has a completely new interface. Instead of defining a single `AddressSpace` and simply mutating that, servers now define a number of `NodeManager`s which may present parts of the address space in different ways. The closest equivalent to the old behavior is adding a `SimpleNodeManager`. See [docs/server.md](docs/server.md) for details.
 - The server no longer automatically samples data from nodes. Instead, you must `notify` the server of changes to variables. The `SyncSampler` type can be used to do this with sampling, and the `SimpleNodeManager` does this automatically.
 - The server is now fully async, and does not define its own tokio runtime.

#### Added
 - It is now possible to define servers that are far more flexible than before, including storing the entire address space in databases or external systems, using notification-based mechanisms for notifications, etc.
 - Tools for managing the server runtime, including graceful shutdown notifying clients, tools for managing the service level, and more.

#### Removed
 - The web interface for the server has been completely removed.

### Client

#### Changed
 - The client is now fully async, and does not define its own tokio runtime. All services are async.

#### Added
 - The client is now able to efficiently restore subscriptions on reconnect. This can be turned off.
 - There are a few more configuration options.
 - A flexible system for request building, making it possible to automatically retry OPC-UA services.
 - A builder-pattern for creating OPC-UA connections, making the connection establishment part of the client more flexible.