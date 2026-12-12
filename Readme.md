# SoilSecurity

Security features for [SOIL](https://github.com/DLR-RB/soil-core-swift) connections.

The package contains:

- `SoilAuthentication`: Authenticate connections with a handshake of SOIL messages, using tokens, shared keys or signatures.
- `SoilEncryption`: Encrypt and authenticate all frames of a connection with keys established by the handshake.
- `SoilAuthorization`: Restrict which paths a connected component may read, write and delete, with access policies.
- `SoilSecurity`: Shared primitives, such as signing keys, rate limiting and security events.

The modules only depend on SOIL and [Swift Crypto](https://github.com/apple/swift-crypto), and work with any transport and encoding.
Protocol versions and keys are not negotiated or renewed, see [versions and key renewal](#versions-and-key-renewal).

The package contains the features which all implementations of SOIL must support, so that components in different languages can connect to each other.
Features which only some applications need are intentionally not included, but can be built on the public interfaces,
see the [extension ideas](docs/Extensions.md).

## Installation

Add the package to the dependencies of your `Package.swift`, and add the product to your target:

```swift
.package(url: "https://github.com/christophhagen/soil-security-swift.git", from: "1.0.0"),
...
.product(name: "SoilAuthentication", package: "soil-security-swift"),
.product(name: "SoilEncryption", package: "soil-security-swift"),
.product(name: "SoilAuthorization", package: "soil-security-swift"),
```

The package requires Swift 6.2 or later, and supports macOS 13, iOS 16, tvOS 16, watchOS 9, Linux and Windows.

## Authentication

The `SoilAuthentication` module authenticates a connection with a handshake of SOIL messages, right after the connection is established.
It's a separate step between the encoding and the components using the connection, so it works with any transport and any encoding:

```
Transport (FrameConnection) → Encoding (MessageConnection) → Authentication → AuthenticatedConnection (MessageConnection)
```

Both sides call the same function, each with its own `AuthenticationMethod`:

```swift
import SoilAuthentication

// Server
let messages = try await connection.authenticate(using: TokenVerification(token: "secret", identity: "admin"), encoding: JsonMessageEncoding())
print(messages.remoteIdentity)    // "admin"
let hosted = await HostedObservableStorage(host: storage, through: messages)

// Client
let messages = try await connection.authenticate(using: TokenAuthentication(token: "secret"), encoding: JsonMessageEncoding())
```

The function is also available for message connections, without the `encoding`.
The returned `AuthenticatedConnection` is used instead of the original connection,
and holds the messages received after the handshake until its receiver is set.
Its `remoteIdentity` is the identity of the remote side, or `nil` if the method doesn't authenticate the remote side.
If the handshake fails, the connection is closed, and an `AuthenticationError` (or the error of a method) is thrown.
Security events (`authenticated`, `authenticationFailed` and `limitExceeded`) are reported to the optional `onEvent` handler.
The held messages are limited by an estimate of their memory (`maxHeldBytes`, 4 MiB by default):
If more messages arrive before the receiver is set, the connection is closed.

### Methods

Both sides must use matching methods, since methods are not negotiated:

| Method | Authenticates | Description |
| --- | --- | --- |
| `TokenAuthentication(token:)` and `TokenVerification(token:identity:)` / `(validate:)` | The presenting side | A token is sent to the remote side. Only send it over connections which authenticate the remote side (e.g. TLS). |
| `SharedKeyAuthentication(identity:keys:)` / `(identity:key:remoteIdentity:)` | Both sides | Both sides prove that they know a key shared by their identities (HMAC-SHA256), without sending it. |
| `SignatureAuthentication(identity:key:remoteKeys:)` / `(remoteKeys:)` | One or both sides | Each side can sign a challenge with its private key, and verify the remote side with public keys (e.g. `Curve25519`; `P256` is deprecated). |

With shared keys and signatures, a client can verify the identity of the server, e.g. with signatures:

```swift
// Server: Proves its identity, and verifies clients
let method = SignatureAuthentication(identity: "server", key: serverKey, remoteKeys: { clientKeys[$0] })
// Client: Proves its identity, and verifies the server
let method = SignatureAuthentication(identity: "sensor", key: clientKey, remoteKeys: { $0 == "server" ? serverPublicKey : nil })
```

Unknown identities are handled like wrong keys, so that the remote side can't find out which identities exist.
The handshake only authenticates the start of the connection, so use an encrypted transport to also protect the connection afterwards.

### Channel binding

Over an encrypted connection, the shared key and signature proofs are bound to the connection with its `channelBinding`.
An attacker in the middle then can't relay the handshake between two encrypted connections,
so the methods are secure even if the encryption doesn't authenticate the remote side.
The binding is used automatically when authenticating an `EncryptedConnection` with `authenticate(using:encoding:)`:

```swift
let encrypted = try await connection.encrypt(using: KeyExchangeEncryption())
let messages = try await encrypted.authenticate(
    using: SharedKeyAuthentication(identity: "sensor", key: key, remoteIdentity: "server"),
    encoding: JsonMessageEncoding())
```

Both sides must use the channel binding, since it's not negotiated.
When authenticating a message connection (e.g. after `apply(encoding:)`), pass the `channelBinding` explicitly.
Tokens can't be bound, since they are transmitted as is, so only send them over encryption which authenticates the remote side.

### Rate limiting

Any method can be wrapped to limit the authentication attempts, e.g. for each remote address, with a `RateLimiter` shared by all connections:

```swift
// Bursts of 5 failed attempts, then one attempt per minute
let limiter = RateLimiter<String, ContinuousClock>(capacity: 5, refillInterval: .seconds(60))

// For each connection
let method = verification.rateLimited(by: limiter, key: remoteAddress)
```

Each attempt consumes a token, which is returned if the remote side is authenticated, so only failed (and concurrent) attempts are limited.
Limited attempts fail immediately with `AuthenticationError.rateLimited`.

### Handshake messages

The [implementation guide](docs/Authentication.md) specifies the handshake and all methods in detail, with test vectors, for implementations in other languages.

Each handshake message is a data message with an empty path and a set of named fields:
The data tree has no samples at the root, and each field is a child node with exactly one sample without a timestamp.
The `type` field (a string) identifies the step of the handshake, and at most 16 fields are allowed.

After the method, both sides confirm the result to each other: Each side sends `type = "accepted"`, and waits for the confirmation of the remote side.
If the remote side failed to authenticate (or is rate limited), a side sends `type = "rejected"` before closing the connection,
which the remote side reports as `AuthenticationError.rejected`.
Other failures (e.g. timeouts or unexpected messages) close the connection without a response.

### Custom methods

New methods implement `AuthenticationMethod`, and exchange `HandshakeMessage`s with the `AuthenticationHandshake`.
The confirmation is handled by the connection:

```swift
struct PasswordVerification: AuthenticationMethod {

    func authenticate(_ handshake: AuthenticationHandshake) async throws -> Identity? {
        let message = try await handshake.receive("password")
        let user = try message.string("user")
        guard try await check(user: user, password: message.string("password")) else {
            throw AuthenticationError.invalidCredentials   // Sends `rejected` to the remote side
        }
        return Identity(user, scopes: ["read"], attributes: ["expires": .integer(expiry)])
    }
}
```

The `attributes` of an `Identity` pass additional information (e.g. the expiry of a token) to the access policies and the application.
Methods which prove the knowledge of a key should sign `handshake.proofData(label, values...)`,
which uses the canonical encoding of the implementation guide, and includes the channel binding.
Custom components can report their own events with `SecurityEvent.custom(name:identity:details:logLevel:)`.
Other encrypted transports (e.g. TLS) can implement `ChannelBound`, so that their channel binding is used automatically.

## Encryption

The `SoilEncryption` module encrypts and authenticates all frames of a connection, with keys established by a short handshake.
It wraps a frame connection, and is itself a frame connection, so it works with any transport, any encoding,
and can be combined with authentication:

```
Transport (FrameConnection) → Encryption → EncryptedConnection (FrameConnection) → Encoding → [Authentication] → Components
```

Both sides call the same function, each with its own `EncryptionMethod`:

```swift
import SoilEncryption

// Server: Proves its identity with a signing key
let encrypted = try await connection.encrypt(using: SignatureEncryption(key: serverKey))
let messages = await encrypted.apply(encoding: JsonMessageEncoding())

// Client: Verifies the public key of the server
let encrypted = try await connection.encrypt(using: SignatureEncryption(remoteKey: serverPublicKey))
```

The returned `EncryptedConnection` is used instead of the original connection,
and holds the frames received after the handshake until its receiver is set.
If the handshake fails, the connection is closed, and an `EncryptionError` (or the error of a method) is thrown.
If a frame is modified, dropped, replayed or reordered after the handshake, the connection is closed,
and `SecurityEvent.protocolViolation` is reported to the optional `onEvent` handler.
A failed handshake is reported as `encryptionFailed`, and held frames beyond `maxHeldBytes` (4 MiB by default) as `limitExceeded`.

Closing an encrypted connection sends an encrypted close frame, so that the remote side can detect
if an attacker cut off the last frames. Check `closeState` once the connection is closed:

```swift
await encrypted.onClose {
    switch encrypted.closeState {
    case .closedByRemote: break // All frames of the remote side were received
    case .truncated: break // Closed without a close frame, the last frames may be missing
    default: break
    }
}
```

### SOIL encryption and transport encryption

SOIL encryption is independent of transport encryption (e.g. TLS with `wss://`):

- **TLS** protects one transport hop, including transport metadata (URLs, headers, cookies, websocket framing),
  and authenticates servers with certificates. It ends at the first proxy or load balancer which terminates TLS.
- **SOIL encryption** protects only the content of the frames, but end-to-end between the two SOIL endpoints,
  over any transport, and authenticates with pre-configured keys instead of certificates.
  It doesn't renew keys, and requires an implementation on both sides.

Use TLS where the transport supports it, add SOIL encryption if frames pass through intermediaries which must not read them,
and use SOIL encryption alone for transports without TLS. The [implementation guide](docs/Encryption.md#comparison-with-transport-encryption) compares both in detail.

### Methods

Both sides must use matching methods, since methods are not negotiated.
All methods use an ephemeral key exchange (X25519), so the keys are unique for each connection,
and can't be recovered later, even with long-term keys (forward secrecy):

| Method | Authenticates | Description |
| --- | --- | --- |
| `KeyExchangeEncryption()` | Nobody | Protects against passive eavesdroppers. Combine it with an authentication bound to the [channel](#channel-binding) to also protect against an attacker in the middle. |
| `SharedKeyEncryption(key:)` | Both sides | Only sides with the same key (e.g. 32 random bytes) derive the same keys. |
| `SignatureEncryption(key:remoteKey:)` / `(key:)` / `(remoteKey:)` | One or both sides | Each side can sign its ephemeral key, and verify the key of the remote side (e.g. `Curve25519`; `P256` is deprecated). |

A common setup verifies the server with signatures, and authenticates the client over the encrypted connection,
like TLS with a password:

```swift
// Client
let messages = try await connection
    .encrypt(using: SignatureEncryption(remoteKey: serverPublicKey))
    .authenticate(using: TokenAuthentication(token: "secret"), encoding: JsonMessageEncoding())
```

### Ciphers

The cipher is independent of the method, and is selected with `encrypt(using:cipher:)`.
Both sides must use the same cipher:

| Cipher | Description |
| --- | --- |
| `.chaChaPoly` (default) | ChaCha20-Poly1305, fast on all platforms |
| `.aesGCM` | AES-256-GCM, for platforms with hardware acceleration, or where AES is required |

Each encrypted frame is 16 bytes larger than the original frame. Nonces are derived from a counter, and are not transmitted.
Keys are not renewed, so with AES-GCM, a connection is closed after encrypting 2^38 bytes (256 GiB) in one direction.

Servers which accept JavaScript clients must use `.aesGCM`, since browsers don't provide ChaCha20-Poly1305.
Encrypted frames are binary, so websocket connections must use binary messages, also for JSON encodings.

### Custom methods

New methods implement `EncryptionMethod`, exchange frames with the `EncryptionHandshake`, and return a secret shared by both sides.
The keys are derived from the secret and all handshake frames, and confirmed by the connection:

```swift
struct PostQuantumEncryption: EncryptionMethod {

    func exchangeKeys(_ handshake: EncryptionHandshake) async throws -> SymmetricKey {
        // Each side must send fresh random data, e.g. an ephemeral public key
        try await handshake.send(localPublicKey)
        let remotePublicKey = try await handshake.receive(count: 32)
        ...
        return sharedSecret
    }
}
```

New ciphers implement `FrameCipher`. The [implementation guide](docs/Encryption.md) specifies the handshake, key derivation and frame format in detail.
A cipher may also only authenticate the frames without encrypting them, e.g. so that intermediaries can inspect them,
see [integrity without confidentiality](docs/Encryption.md#integrity-without-confidentiality).

## Authorization

The `SoilAuthorization` module restricts access to a storage with an `AccessPolicy`.
The policy is applied by wrapping the storage before hosting it over a connection, so that each connection uses its own policy:

```swift
import SoilAuthorization

let shared = SharedObservingStorage(wrapping: storage)

// Server: after authenticating a client
let identity = messages.remoteIdentity
var policy = AccessPolicy()                                         // Denies everything
policy.allow(.read, at: ["sensors"])                                // The full sub-tree
policy.deny(.read, at: ["sensors", "internal"])
policy.allow(.all, at: ["users", identity?.name ?? ""])
if identity?.scopes.contains("config") == true {
    policy.allow([.write, .delete], at: ["config"], depth: 0)       // Only the node itself
}
let hosted = await messages.host(await shared.makeClient(), policy: policy, onEvent: logger.log(securityEvent:))
```

The returned `HostedObservableStorage` must be retained for as long as the connection is used.
Storages can also be wrapped directly with `storage.authorized(by: policy, for: identity)`,
which works with any `Storage`, `ObservableStorage` or `Receiver`, also without a connection.

The rules work like subscription rules, and are evaluated by `PathRules` from SOIL:

- `read`, `write` and `delete` (`AccessOperation`) are permitted independently. Data sent to subscribers counts as a read.
- A rule applies to its path and all paths up to `depth` levels below it (`nil` covers the full sub-tree).
- The deepest path with an applicable rule decides, and for rules on the same path, the smaller depth takes precedence.
- Everything that isn't explicitly allowed is denied.

Denied parts of an operation are removed instead of rejecting the operation:

- Writes only store the permitted parts of a tree.
- Reads only return the permitted parts of a tree, including requests without samples, so the names of denied nodes aren't revealed.
  Denied reads return an empty tree, which looks the same as a path without data.
- Deletes are forwarded if the full region is permitted, and otherwise only delete the permitted nodes individually.
- Subscriptions can be made for any path, but subscribers only receive data which they are permitted to read.

Reads are filtered before the hosted storage creates the responses, so the remote side always receives complete responses and never waits for a timeout.
Each fully or partially denied operation is reported as `SecurityEvent.accessDenied`.

### Changing permissions

A `DynamicAccessControl` changes the permissions of a connection while it is used, e.g. to revoke access:

```swift
let control = DynamicAccessControl(policy)
let hosted = await messages.host(client, policy: control)
...
control.update(.denyAll)    // Applies to all following operations
```

### Custom access control

The authorized components accept any `AccessControl`, so other models (e.g. rules depending on the time,
or on the attributes of an identity) can be implemented. Only `isPermitted(_:at:)` is required:

```swift
struct OwnDataOnly: AccessControl {

    let identity: String

    func isPermitted(_ operation: AccessOperation, at path: Path) -> Bool {
        path.starts(with: ["users", identity])
    }
}
```

The default implementations check each node of a tree, and can be replaced with more efficient checks for regions
(`permitsAll` and `mayPermitAny`), like the implementation of `AccessPolicy`.

## Versions and key renewal

### Protocol versions

The handshakes and frame formats are stable, and implementations in other languages can rely on the
[authentication](docs/Authentication.md) and [encryption](docs/Encryption.md) guides and their test vectors.
Since versions are not negotiated, a change to the protocol would break compatibility with existing components,
and is only considered if a security issue requires it.

The handshakes don't contain protocol versions, method names or cipher names, and nothing is negotiated, by design.
If the two sides use different versions or configurations, the handshake fails with a generic error
(e.g. `invalidMessage` for the authentication, or `keyMismatch` and `invalidFrame` for the encryption),
without revealing which part didn't match.

Matching the two sides is part of the architecture of a system, not of the protocol,
just like the choice of transport, message encoding and keys, which must also match without being announced.
This keeps the handshakes small, and avoids downgrade attacks, where an attacker forces both sides to fall back to a weaker option.
Common cases can be handled outside the protocol:

- **Coordinated updates.** Systems where all components are deployed together update both sides at the same time.
- **Separate endpoints.** A server offers the old and the new configuration on separate endpoints (e.g. `/v1` and `/v2`, or different ports),
  each with a fixed configuration. Clients move to the new endpoint at their own pace, and the old endpoint is removed afterwards.
  The version is selected by the address, in the same way as the message encoding.
- **Server first.** For changes which only add options (e.g. accepting additional identities or keys in a lookup),
  the accepting side is updated first, and the other sides afterwards.
- **Fallback.** A client may retry with an older configuration after a failed handshake, but an attacker can cause the failure,
  so this is only acceptable as long as the older configuration is still considered secure.
  The fallback should be removed once all servers support the new configuration.

Each side should log its configuration (e.g. the method, cipher and endpoint), since the errors don't identify the mismatch.

### Key renewal

Keys are not renewed during a connection. The keys of an encrypted connection are only used for that connection,
and a connection is closed once a key reaches the limit of its cipher (2^38 bytes in one direction for AES-GCM, see [Ciphers](#ciphers)).

Components should establish a new connection instead, which performs a new handshake with new ephemeral keys.
Many applications already reconnect automatically after a connection was closed (e.g. after network changes),
and the same mechanism covers closed connections due to key limits.
Long-term keys and tokens are replaced in the same way: Update the configuration or the key lookup,
and close the existing connections, so that the components reconnect with the new keys.
Reconnections should use a backoff, and should not be attempted automatically after errors which aren't temporary
(`isTemporary` of `AuthenticationError` and `EncryptionError`, e.g. `rejected` or `keyMismatch`), since they won't change by retrying.

## License

This repository is provided under the [MIT license](LICENSE.txt).

## Contributing

Contributions to this project are welcome.
You may open issues, fix or expand documentation, provide new functionality or create more and better tests.
If you have a minor contribution you can open a pull request right away.
For any major contribution please open an issue first or discuss with the repository maintainer.
New features may be added if they are commonly needed, and can't be implemented well with the public interfaces.
