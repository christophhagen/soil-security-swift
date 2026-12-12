# CHANGELOG

## 1.0.0

The first release of the SOIL security features in Swift.

### SoilAuthentication

- Authentication of connections with a handshake of SOIL messages, independent of transport and encoding
- Methods for tokens (`TokenAuthentication`, `TokenVerification`), shared keys (`SharedKeyAuthentication`, HMAC-SHA256) and signatures (`SignatureAuthentication`, Curve25519 and P-256)
- Mutual authentication, with identities, scopes and attributes of the remote side
- Channel binding of the proofs to encrypted connections, to prevent relaying the handshake
- Rate limiting of authentication attempts with `rateLimited(by:key:)`
- `AuthenticationMethod` and `AuthenticationHandshake` for custom methods

### SoilEncryption

- Encryption and authentication of all frames of a connection, with keys established by a handshake
- Ephemeral key exchange (X25519) with forward secrecy for all methods
- Methods without authentication (`KeyExchangeEncryption`), with shared keys (`SharedKeyEncryption`) and with signatures (`SignatureEncryption`)
- Ciphers ChaCha20-Poly1305 and AES-256-GCM, and `FrameCipher` for custom ciphers
- Detection of modified, dropped, replayed and reordered frames
- Authenticated close with an encrypted close frame, which detects truncated connections (`closeState`)
- `EncryptionMethod` and `EncryptionHandshake` for custom methods

### SoilAuthorization

- Access policies to restrict reading, writing and deleting of paths for each connection
- Filtering of denied parts of operations, so that denied nodes aren't revealed
- Authorized wrappers for storages, observable storages and receivers
- `DynamicAccessControl` to change permissions while a connection is used, and `AccessControl` for custom models

### SoilSecurity

- Shared primitives: signing keys, canonical encoding, secure random data, message size limits and rate limiting
- Security events for authentication, encryption, authorization and limits

### Documentation

- Implementation guides for the authentication and encryption handshakes, with test vectors for implementations in other languages
- Design notes on protocol versions (not negotiated) and key renewal (by reconnecting)
- Ideas for extensions, which can be built on the public interfaces

Supports macOS 13+, iOS 16+, tvOS 16+, watchOS 9+, Linux and Windows (Swift 6.2+).
