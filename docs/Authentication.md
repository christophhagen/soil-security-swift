# SOIL Authentication: Implementation Guide

This document specifies the authentication handshake of the `SoilAuthentication` module,
so that implementations in other languages can interoperate with the Swift implementation.
It describes the message format, the common handshake procedure, each authentication method,
and provides test vectors.

The key words "must", "must not", "should" and "may" are used as in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119).

## Contents

- [Overview](#overview)
- [Handshake messages](#handshake-messages)
- [Handshake procedure](#handshake-procedure)
- [Errors](#errors)
- [Canonical encoding and proofs](#canonical-encoding-and-proofs)
- [Channel binding](#channel-binding)
- [Token authentication](#token-authentication)
- [Shared key authentication](#shared-key-authentication)
- [Signature authentication](#signature-authentication)
- [Rate limiting](#rate-limiting)
- [Security events](#security-events)
- [Implementing new methods](#implementing-new-methods)
- [Test vectors](#test-vectors)
- [Conformance checklist](#conformance-checklist)

## Overview

Authentication is performed with ordinary SOIL messages, right after a connection is established,
and before the connection is used for anything else.
It's a separate layer between the message encoding and the components using the connection,
so it works with any transport and any message encoding:

```
Transport (frames) → Encoding (messages) → Authentication → Authenticated connection (messages)
```

The design follows a few principles:

- **No negotiation.** Both sides are configured with matching methods in advance. No method names or versions are exchanged.
  If the methods don't match, the handshake fails with an `invalidMessage` error.
  Protocol versions are not identified either, by design: Matching the two sides is part of the system architecture,
  like the choice of the message encoding, see [versions and key renewal](../Readme.md#versions-and-key-renewal).
- **No fixed roles.** Every method has the same interface on both sides: It exchanges messages,
  and then returns the identity of the remote side, or nothing if the method doesn't authenticate the remote side.
  This covers one-way authentication (in either direction) and mutual authentication.
- **Common confirmation.** After the method, both sides confirm the result to each other with the same final messages,
  independent of the method.

An *identity* consists of a name (string), and an optional set of scopes (strings), which are determined locally
(e.g. by a token lookup) and are never transmitted.

## Handshake messages

### Format

Each handshake message is a SOIL message with these properties:

| Property | Value when sending | Requirement when receiving |
| --- | --- | --- |
| `type` | `data` | Must be `data` |
| `path` | Empty | Must be empty |
| `data` | A tree of fields (see below) | See below |
| `time`, `id`, `count`, `depth`, `end` | Not set | Ignored |

The data tree has **no samples at the root**, and contains each field as a **child node**:

- The name of the child node is the name of the field.
- Each child node has **exactly one sample**, whose value is the value of the field.
- The sample has **no timestamp** when sending. Timestamps are ignored when receiving.
- Child nodes have **no children** of their own.

Every handshake message has a field `type` with a **string** value, which identifies the step of the handshake (e.g. `hello`).
Field values use the SOIL value types: Binary values (nonces, proofs, signatures) must use the SOIL `data` type,
not strings containing hex or base64. Strings are UTF-8.

A message received during the handshake **must be rejected** with `invalidMessage` if any of the following is true:

1. The message type is not `data`.
2. The path is not empty.
3. The root of the tree has samples.
4. The tree has more than **16** child nodes (fields, including `type`).
5. A child node has children, or does not have exactly one sample.
6. The `type` field is missing, or is not a string.

Fields not used by a method are ignored. A field which is required by a method, but missing or of the wrong type,
is an `invalidMessage` error. If a method requires binary values of a specific length (e.g. 32-byte nonces),
other lengths are also an `invalidMessage` error.

### Example

The message `type = "hello"`, `identity = "sensor"`, `nonce = <32 bytes>` corresponds to the SOIL message:

```
type: data
path: []
data:
  ├─ type:     [ { value: "hello" } ]
  ├─ identity: [ { value: "sensor" } ]
  └─ nonce:    [ { value: <data, 32 bytes> } ]
```

The final representation depends on the message encoding of the connection (JSON, compact JSON, binary, ...).

### Final messages

Two messages are used by the common handshake procedure, independent of the method. Neither has fields other than `type`:

| Message | Meaning |
| --- | --- |
| `type = "accepted"` | The sender completed its method successfully, and accepts the remote side |
| `type = "rejected"` | The sender rejects the remote side (invalid credentials, or too many attempts) |

Methods must not use the types `accepted` and `rejected` for their own messages.

## Handshake procedure

Both sides perform the same procedure, each with its own method.

### 1. Preparation

Before any message is sent, an implementation **must**:

1. Receive all messages of the connection from now on, in the order of arrival, and **queue** them until they are read.
   Messages may arrive before the method waits for them (both sides may send concurrently), and must not be lost.
   This includes messages that arrive while the encoding layer is set up:
   If the transport delivers frames before the handshake is ready, they must be held, not dropped.
2. Detect the closing of the connection.
3. Start a timer for the whole handshake, including the confirmation. The Swift implementation uses **10 seconds** by default.

### 2. Method

The method of this side is performed. It sends and receives handshake messages, and either returns
the identity of the remote side (or no identity), or fails with an error.

Methods read messages in order with two operations:

- **receive():** Wait for the next queued message, and check its [format](#format).
- **receive(type):** Like `receive()`, but the message must have a specific type:
  - If the type matches, the message is returned.
  - If the type is `rejected`, the handshake fails with `rejected`.
  - Otherwise, the handshake fails with `invalidMessage`.

### 3. Confirmation

If the method succeeds:

1. Send `type = "accepted"`.
2. Wait for the next message with `receive("accepted")`.
3. The handshake is complete. Messages received after the `accepted` message of the remote side
   are regular messages of the authenticated connection, and must be delivered to its receiver
   in order. Messages that arrive before the receiver is set must be held, not dropped.

Since each side sends `accepted` before waiting for the remote side, the confirmations can't deadlock.
A side must not send other messages before it has received the `accepted` message of the remote side.

### 4. Failure

If the method or the confirmation fails:

1. If the error is `invalidCredentials` or `rateLimited`, send `type = "rejected"`.
   For all other errors, no message is sent, so that the remote side can distinguish the failure (e.g. to connect again later).
2. Close the connection.
3. Report the error.

### Closing and timeouts

- If the timer expires, the handshake fails with `timedOut`, and queued messages are discarded.
- If the connection is closed, waiting for a message fails with `connectionClosed`,
  but **messages received before the closing can still be read**.
  This is required so that a `rejected` message sent right before closing is reported as `rejected`,
  and not as `connectionClosed`.
- **Sending on a closed connection must not fail the handshake.** A side may still be sending
  (e.g. its `accepted` message) when the remote side rejects it and closes the connection.
  The send has no effect, and the next receive reports the queued `rejected` message.
  Sending fails only after a timeout, or after the handshake is complete.
- Messages which arrive after a failure other than closing are discarded.

### Sequence

```
Side A                                      Side B
  |  (method messages, in both directions)    |
  | <---------------------------------------> |
  |                                           |
  |  type = "accepted"                        |
  | ----------------------------------------> |
  |                        type = "accepted"  |
  | <---------------------------------------- |
  |                                           |
  |  (regular messages of the connection)     |
```

## Errors

| Error | Description | Temporary | Sends `rejected` |
| --- | --- | --- | --- |
| `rejected` | The remote side rejected the credentials of this side | No | No |
| `invalidCredentials` | The remote side failed to authenticate (wrong key, unknown identity, invalid token, missing proof) | No | Yes |
| `rateLimited` | Too many authentication attempts were made | Yes | Yes |
| `timedOut` | The handshake did not complete in time | Yes | No |
| `connectionClosed` | The connection was closed during the handshake | Yes | No |
| `invalidMessage` | The remote side sent a message that does not fit the handshake, e.g. if it uses a different method | Yes | No |

*Temporary* errors may succeed when connecting again later. Clients should not reconnect automatically after
`rejected` or `invalidCredentials`, and should back off after `rateLimited`.

Methods may also fail with other, implementation-specific errors (e.g. a failed key lookup).
These are treated like the errors that don't send `rejected`.

Note that a side which is rate limited by the remote side receives `rejected`, since the reason is not transmitted.

## Canonical encoding and proofs

The shared key and signature methods compute proofs over a byte sequence, which both sides must construct identically.
It's the **canonical encoding** of a list of SOIL values, which is independent of the message encoding of the connection.

### Canonical encoding

Each value starts with a one-byte type tag, followed by its content.
All lengths and counts are unsigned 64-bit integers in **big-endian** byte order (8 bytes).

| Type | Tag | Content |
| --- | --- | --- |
| null | `0x00` | None |
| integer | `0x01` | The value as a signed 64-bit integer (two's complement), 8 bytes big-endian |
| double | `0x02` | The IEEE 754 bit pattern, 8 bytes big-endian |
| string | `0x03` | Length of the UTF-8 bytes, followed by the UTF-8 bytes |
| data | `0x04` | Length of the bytes, followed by the bytes |
| path | `0x05` | Number of components, followed by each component (length and UTF-8 bytes, without tag) |
| list | `0x06` | Number of elements, followed by each element (with tag) |
| map | `0x07` | Number of entries, followed by each entry sorted by the UTF-8 bytes of the key: the key (length and UTF-8 bytes, without tag), then the value (with tag) |

The authentication methods only use null, string, data and list.

### Proof data

The data covered by a proof is the canonical encoding of a **list**, whose first element is a **label string**
which identifies the purpose of the proof, followed by the values bound to the proof:

```
proofData(label, v1, v2, ...) = canonical(list[string(label), v1, v2, ...])
```

For example, `proofData("L", string("a"), null)` is:

```
06 0000000000000003          list with 3 elements
03 0000000000000001 4c       string "L"
03 0000000000000001 61       string "a"
00                           null
```

Since every value is prefixed with its type and length, values can't be shifted between each other.

## Channel binding

A channel binding is a secret value which is unique to an underlying encrypted connection, and identical on both sides,
such as the `channelBinding` of an [encrypted connection](Encryption.md#key-derivation) (32 bytes).
If the application provides a channel binding to the handshake, the shared key and signature methods append it
to their proof data as a **data** value, after all other values:

```
proofData(label, v1, v2, ..., data(channel binding))
```

Without a channel binding, nothing is appended, so the proofs are the same as without encryption.

The binding prevents an attacker in the middle from relaying the handshake between two encrypted connections,
e.g. if the encryption itself doesn't authenticate the remote side (an ephemeral key exchange):
The attacker has a different encrypted connection with each side, so a proof created for one connection is invalid on the other.

Channel bindings are not negotiated: Both sides must provide the channel binding, otherwise the proofs don't match,
and the handshake fails with `invalidCredentials`. The token method can't be bound, since the token itself is transmitted.

The Swift implementation uses the channel binding of an `EncryptedConnection` automatically, when it is authenticated
with `authenticate(using:encoding:)`, so that the binding can't be forgotten. An explicitly provided channel binding takes precedence.
Other implementations should also bind the authentication to an underlying encrypted connection by default.

## Token authentication

A one-way method: One side presents a token, and the other side verifies it and determines the identity.
The presenting side does not authenticate the remote side, so tokens must only be sent over connections which
encrypt them and authenticate the remote side by other means, since the token is transmitted as is:
e.g. an [encrypted connection](Encryption.md) with signature encryption verifying the server, shared key encryption, or TLS.
Encryption without authentication (a plain key exchange) is not sufficient, since an attacker in the middle can obtain the token.

### Configuration

| Side | Swift | Configuration |
| --- | --- | --- |
| Presenting | `TokenAuthentication(token:)` | The token (string) |
| Verifying | `TokenVerification(token:identity:)` | A single token and the identity of the presenting side |
| Verifying | `TokenVerification(validate:)` | A function returning the identity (with scopes) for a token, or nothing to reject it |

### Messages

| Step | Sender | Message | Fields |
| --- | --- | --- | --- |
| 1 | Presenting side | `token` | `token`: string |

### Procedure

**Presenting side:**

1. Send `type = "token"`, `token = <token>`.
2. Return no identity.

**Verifying side:**

1. `receive("token")`, read the `token` field (string, otherwise `invalidMessage`).
2. Look up the identity for the token. If there is none, fail with `invalidCredentials`.
3. Return the identity.

Tokens **must be compared in constant time**, independent of the position of the first difference and of the lengths.
The Swift implementation compares HMAC-SHA256 codes of both tokens (with a random key) using a constant-time comparison.
Lookups of many tokens should use a hash of the token as the key.

### Example

```
Presenting                                  Verifying
  |  token  { token: "secret" }               |
  | ----------------------------------------> |
  |  accepted                                 |
  | ----------------------------------------> |
  |                                 accepted  |
  | <---------------------------------------- |   (or "rejected" and closing)
```

## Shared key authentication

A mutual, symmetric method: Both sides perform the same steps, and prove to each other that they know a key
shared by their two identities, without transmitting it.
Each side has an identity, and selects the key based on the identity of the remote side,
so a server can have a different key for each client, and a client can require a specific identity of the server.

### Configuration

| Swift | Configuration |
| --- | --- |
| `SharedKeyAuthentication(identity:keys:)` | The identity of this side, and a function returning the key for a remote identity (or nothing for unknown identities) |
| `SharedKeyAuthentication(identity:key:remoteIdentity:)` | The identity of this side, a single key, and the required identity of the remote side |

Keys are byte sequences, which **must have high entropy** (e.g. 32 random bytes).
Both sides send their proof before checking the proof of the remote side, so an unauthenticated remote side
obtains a proof, which could be used to guess a weak key (e.g. a password) offline.

### Messages

| Step | Sender | Message | Fields |
| --- | --- | --- | --- |
| 1 | Each side | `hello` | `identity`: string, the identity of the sender; `nonce`: data, 32 random bytes |
| 2 | Each side | `proof` | `proof`: data, the HMAC-SHA256 code of the sender |

### Procedure

Each side performs these steps, where *local* refers to this side and *remote* to the other side:

1. Create a **local nonce** of 32 bytes from a cryptographically secure random generator.
2. Send `type = "hello"`, `identity = <local identity>`, `nonce = <local nonce>`.
3. `receive("hello")`, read `identity` (string) as the **remote identity**, and `nonce` (data, exactly 32 bytes) as the **remote nonce**.
   If the remote nonce equals the local nonce, fail with `invalidMessage` (see below).
4. Look up the key for the remote identity. An empty key is treated like an unknown identity.
   **If the identity is unknown, continue with a random key of 32 bytes**, so that the remote side can't distinguish
   unknown identities from wrong keys. Don't fail at this point.
5. Compute the local proof, and send `type = "proof"`, `proof = <local proof>`:
   ```
   HMAC-SHA256(key, proofData("SOIL-shared-key",
       string(local identity), string(remote identity), data(local nonce), data(remote nonce)
       [, data(channel binding)]))
   ```
   The channel binding is only appended if it is provided, see [channel binding](#channel-binding).
6. `receive("proof")`, and read `proof` (data) as the remote proof.
7. Compute the expected remote proof, with the identities and nonces swapped:
   ```
   HMAC-SHA256(key, proofData("SOIL-shared-key",
       string(remote identity), string(local identity), data(remote nonce), data(local nonce)
       [, data(channel binding)]))
   ```
8. If the remote proof doesn't match (compared in **constant time**), or the identity was unknown in step 4,
   fail with `invalidCredentials`.
9. Return the remote identity (without scopes).

The order of the values differs for both sides, so a proof can't be reflected back to its sender,
even if both sides have the same identity. The values of both sides are only equal if the remote side sends the nonce
of the local side, e.g. if an attacker reflects the messages of a side back to it. This is rejected in step 3,
since the side would otherwise accept its own proof, if it knows a key for its own identity (e.g. a group key).

### Example

```
Client (identity "sensor")                  Server (identity "server")
  |  hello { identity: "sensor", nonce: Nc }  |
  | ----------------------------------------> |
  |  hello { identity: "server", nonce: Ns }  |
  | <---------------------------------------- |
  |  proof { proof: HMAC(k, sensor|server|Nc|Ns) }
  | ----------------------------------------> |
  |  proof { proof: HMAC(k, server|sensor|Ns|Nc) }
  | <---------------------------------------- |
  |  accepted                       accepted  |
  | <---------------------------------------> |
```

Both `hello` messages are sent without waiting, so they may cross. The same applies to the proofs.

## Signature authentication

A one-way or mutual method with asymmetric keys: Each side can prove its identity by signing the nonce
of the remote side with its private key, verify the remote side with public keys, or both.
Both sides perform the same steps, and the `hello` message indicates what each side does,
so that no side waits for a proof that is never sent.

### Configuration

| Swift | Proves this side | Verifies remote side |
| --- | --- | --- |
| `SignatureAuthentication(identity:key:)` | Yes, with identity and signing key | No |
| `SignatureAuthentication(identity:key:remoteKeys:)` | Yes, with identity and signing key | Yes, with a function returning the verification key for a remote identity |
| `SignatureAuthentication(remoteKeys:)` | No | Yes |

### Signature algorithms

The method itself doesn't identify the algorithm, which is determined by the configured keys.
Both sides must use the same algorithm for a pair of keys. The Swift implementation supports:

| Key type | Signature (`signature` field) |
| --- | --- |
| Ed25519 (`Curve25519.Signing`) | 64 bytes, as specified in [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032). The Swift implementation creates randomized signatures, which verify like deterministic ones. |
| ECDSA P-256 (`P256.Signing`), **deprecated** | ECDSA with SHA-256 over the signed data, as the raw 64-byte concatenation `r ‖ s` (each 32 bytes big-endian), not DER |
| HMAC (`HMACKey`) | HMAC-SHA256 code over the signed data (32 bytes). Both sides then share the key, so prefer shared key authentication. |

Other implementations may support further algorithms, if both sides agree on them.

The use of P-256 is deprecated. New deployments must use Ed25519, and other implementations don't need to support P-256.
P-256 keys are only accepted by the Swift implementation for existing deployments, and the support may be removed in a future version.
P-256 is not supported for the key agreement of the [encryption](Encryption.md#methods).

### Messages

| Step | Sender | Message | Fields |
| --- | --- | --- | --- |
| 1 | Each side | `hello` | `identity`: string, only if the sender proves its identity; `nonce`: data, 32 random bytes, only if the sender requires a proof of the remote side |
| 2 | Each side which received a nonce, and has a signing key | `proof` | `signature`: data |

### Procedure

Each side performs these steps:

1. If this side verifies the remote side, create a **local nonce** of 32 random bytes. Otherwise, there is no local nonce.
2. Send `type = "hello"` with:
   - `identity = <local identity>`, if this side has a signing key. Otherwise, the field is omitted.
   - `nonce = <local nonce>`, if this side verifies the remote side. Otherwise, the field is omitted.
3. `receive("hello")`:
   - If `identity` is present, it must be a string (the **remote identity**), otherwise `invalidMessage`.
   - If `nonce` is present, it must be data of exactly 32 bytes (the **remote nonce**), otherwise `invalidMessage`.
   - If both the local and the remote nonce are present, and they are equal, fail with `invalidMessage`.
     Otherwise an attacker could reflect the messages of a side back to it, and the side would verify its own signature,
     if it knows the verification key of its own identity.
4. If this side verifies the remote side, but the remote identity is absent, fail with `invalidCredentials`.
5. If the remote nonce is present and this side has a signing key, sign and send `type = "proof"`, `signature = <signature>` over:
   ```
   proofData("SOIL-signature",
       string(local identity), remote identity or null, data(remote nonce), local nonce or null
       [, data(channel binding)])
   ```
   The channel binding is only appended if it is provided, see [channel binding](#channel-binding).
   If the remote nonce is present, but this side has no signing key, nothing is sent.
   The remote side then fails in step 4, and sends `rejected`, which this side receives during the confirmation.
6. If this side doesn't verify the remote side, return no identity.
7. `receive("proof")`, and read `signature` (data).
8. Look up the verification key for the remote identity. This is done **after** receiving the proof,
   so that unknown identities behave like wrong keys. If the identity is unknown, verify the signature
   with a random substitute key anyway, so that unknown identities can't be distinguished by timing.
9. Verify the signature over the data signed by the remote side:
   ```
   proofData("SOIL-signature",
       string(remote identity), local identity or null, data(local nonce), remote nonce or null
       [, data(channel binding)])
   ```
   Here, *local identity* is the identity this side sent in its `hello` message (null if it sent none),
   and *remote nonce* is the nonce of the remote `hello` message (null if there was none).
10. If the key is unknown or the signature is invalid, fail with `invalidCredentials`.
11. Return the remote identity (without scopes).

The signed data binds the signature to its purpose, the identity of the signer, the identity of the verifier,
and the nonces of both sides, so it can't be replayed in other handshakes.

### Examples

Mutual authentication:

```
Client (identity "sensor")                  Server (identity "server")
  |  hello { identity: "sensor", nonce: Nc }  |
  | ----------------------------------------> |
  |  hello { identity: "server", nonce: Ns }  |
  | <---------------------------------------- |
  |  proof { signature: Sign(kc, sensor|server|Ns|Nc) }
  | ----------------------------------------> |
  |  proof { signature: Sign(ks, server|sensor|Nc|Ns) }
  | <---------------------------------------- |
  |  accepted                       accepted  |
  | <---------------------------------------> |
```

Only the client is authenticated (the server has no signing key, the client doesn't verify):

```
Client (identity "sensor")                  Server
  |  hello { identity: "sensor" }             |
  | ----------------------------------------> |
  |  hello { nonce: Ns }                      |
  | <---------------------------------------- |
  |  proof { signature: Sign(kc, sensor|null|Ns|null) }
  | ----------------------------------------> |
  |  accepted                       accepted  |
  | <---------------------------------------> |
```

Only the server is authenticated (for example, a client verifying the server, without having a key of its own):

```
Client                                      Server (identity "server")
  |  hello { nonce: Nc }                      |
  | ----------------------------------------> |
  |  hello { identity: "server" }             |
  | <---------------------------------------- |
  |  proof { signature: Sign(ks, server|null|Nc|null) }
  | <---------------------------------------- |
  |  accepted                       accepted  |
  | <---------------------------------------> |
```

## Rate limiting

Rate limiting is optional, and only affects the local side, so it doesn't change the messages.
It wraps any method, and limits the attempts for a key chosen by the application (e.g. the remote address),
with a token bucket shared by all connections:

1. Before the method starts (and before any message is read), consume one token for the key.
   If no token is available, fail with `rateLimited` (which sends `rejected` and closes the connection).
2. Perform the method.
3. If the method succeeds, return the token, so that only failed and concurrent attempts are limited.

The token bucket of the Swift implementation (`RateLimiter` in `SoilSecurity`) holds up to `capacity` tokens,
and refills one token per `refillInterval`. The number of tracked keys is limited, and full buckets are removed first.

## Security events

The Swift implementation reports these events to an optional handler, and other implementations should provide equivalent information:

| Event | When |
| --- | --- |
| `authenticated(identity)` | The handshake is complete, and the method returned an identity of the remote side |
| `limitExceeded(identity: nil, limit: "authentication attempts")` | The handshake failed with `rateLimited` |
| `authenticationFailed(reason)` | The handshake failed with any other error |
| `limitExceeded(identity: nil, limit: <description>)` | The messages held after the handshake, before the receiver was set, exceeded the size limit (reported once) |

Events must never contain secrets (tokens, keys, nonces, proofs or signatures).

## Implementing new methods

New methods should follow the same structure, so that they can be combined with the common procedure:

- Use the [handshake message format](#format), with a distinct `type` for each step, and at most 16 fields.
- Don't use the types `accepted` and `rejected`.
- Read messages with `receive(type)`, so that rejections and mismatched methods are detected.
- Return the identity of the remote side if it was authenticated, or nothing otherwise.
- Fail with `invalidCredentials` if the remote side failed to authenticate, so that it is notified.
- Bind proofs to a unique label, both identities and fresh random nonces of the verifying side,
  using the [proof data](#proof-data) format.
- Append the [channel binding](#channel-binding) to the proof data, if it is provided.
  The Swift implementation provides both with `AuthenticationHandshake.proofData(label, values...)`.
- Handle unknown identities like wrong credentials, also in timing.
- Reject messages which make the values of both sides equal (e.g. the own nonce), so that reflected messages are detected.
- Compare secrets and authentication codes in constant time.
- Never send all messages of a step and then wait for a message that the remote side only sends conditionally,
  unless the condition is known from a previous message (see the `hello` message of the signature method).

## Test vectors

All values are hexadecimal. The vectors are checked by the Swift test suite (`TestVectorTests`),
and were computed independently from this specification.

### Inputs

| Name | Value |
| --- | --- |
| Shared key | `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` (bytes `0x00` to `0x1f`) |
| Client identity | `sensor` |
| Server identity | `server` |
| Client nonce `Nc` | `202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f` (bytes `0x20` to `0x3f`) |
| Server nonce `Ns` | `404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f` (bytes `0x40` to `0x5f`) |
| Ed25519 private key (seed) of the client | `606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f` (bytes `0x60` to `0x7f`) |
| Ed25519 public key of the client | `174553b456dddfc6908ecab1c101fe6ab21e2baa0617795b7d43a63482993fd5` |
| Channel binding `B` | `808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f` (bytes `0x80` to `0x9f`) |

### Shared key

Proof data of the client, `proofData("SOIL-shared-key", "sensor", "server", Nc, Ns)`:

```
06 0000000000000005
03 000000000000000f 534f494c2d7368617265642d6b6579
03 0000000000000006 73656e736f72
03 0000000000000006 736572766572
04 0000000000000020 202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
04 0000000000000020 404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
```

Proof of the client: `956b8fb243b68ab75e3fa84c3c10699ca726f9226616bdbbf94f3c39a852bb0d`

Proof data of the server, `proofData("SOIL-shared-key", "server", "sensor", Ns, Nc)`:

```
06 0000000000000005
03 000000000000000f 534f494c2d7368617265642d6b6579
03 0000000000000006 736572766572
03 0000000000000006 73656e736f72
04 0000000000000020 404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
04 0000000000000020 202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
```

Proof of the server: `e9d2447df53aad4a91db181a36f605528142146a93164c3a389d041b29cef589`

### Signature

Data signed by the client in a mutual handshake, `proofData("SOIL-signature", "sensor", "server", Ns, Nc)`:

```
06 0000000000000005
03 000000000000000e 534f494c2d7369676e6174757265
03 0000000000000006 73656e736f72
03 0000000000000006 736572766572
04 0000000000000020 404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
04 0000000000000020 202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
```

Ed25519 signature (deterministic, RFC 8032):

```
623687a81659f14ed00052c8b3f4000f2a5120943ee5e064157c99875a80fedc
1b3fcece23315d3e6252eae803b9ea9925d625ba6e181e235399f1571dc6ee01
```

Data signed by the client, if only the client is authenticated (the server has no identity, and the client sent no nonce),
`proofData("SOIL-signature", "sensor", null, Ns, null)`:

```
06 0000000000000005
03 000000000000000e 534f494c2d7369676e6174757265
03 0000000000000006 73656e736f72
00
04 0000000000000020 404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
00
```

Ed25519 signature (deterministic, RFC 8032):

```
775bccf2b54ca117599f4fa17480f911b0fe1473d23e7c9826acb3fa6f7e2c69
c4170cb00f6ef4e297d9dc995716a5e54101c026595582dbd0a2e735538dd304
```

### Channel binding

Proof data of the client with the shared key method, `proofData("SOIL-shared-key", "sensor", "server", Nc, Ns, B)`:

```
06 0000000000000006
03 000000000000000f 534f494c2d7368617265642d6b6579
03 0000000000000006 73656e736f72
03 0000000000000006 736572766572
04 0000000000000020 202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
04 0000000000000020 404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
04 0000000000000020 808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f
```

Proof of the client: `6cea51cbd617f40ad999e55ad4973f5d6dec6acbbfddb05172e3c24431f8b274`

Proof of the server, over `proofData("SOIL-shared-key", "server", "sensor", Ns, Nc, B)`:
`43b0e9b3c9fa79817239668dcc1df87dadacfe984d893a8d86b31416462e7779`

Data signed by the client in a mutual signature handshake, `proofData("SOIL-signature", "sensor", "server", Ns, Nc, B)`:

```
06 0000000000000006
03 000000000000000e 534f494c2d7369676e6174757265
03 0000000000000006 73656e736f72
03 0000000000000006 736572766572
04 0000000000000020 404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
04 0000000000000020 202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
04 0000000000000020 808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f
```

Ed25519 signature (deterministic, RFC 8032):

```
2431ec203d2985f465267c97ba37ec4e4227b1b507259b8676f182cb451f9fb9
b4be3def40ab14c8f8d258626eafd1cb0a1b0ea55c2aaaf267cf2e509d0ec400
```

## Conformance checklist

An implementation is compatible with the Swift implementation if it:

- [ ] Sends handshake messages as `data` messages at the empty path, with one untimed sample per field, and a string `type` field.
- [ ] Rejects received handshake messages which violate the [format rules](#format) with `invalidMessage`, including more than 16 fields.
- [ ] Uses the SOIL `data` type for binary fields, and requires 32-byte nonces.
- [ ] Queues all messages from the start of the handshake, including frames that arrive before the encoding layer is ready.
- [ ] Maps a received `rejected` message to the `rejected` error, and other unexpected types to `invalidMessage`.
- [ ] Sends `accepted` after its method, and waits for the `accepted` message of the remote side.
- [ ] Sends `rejected` only for `invalidCredentials` and `rateLimited`, and closes the connection after every failure.
- [ ] Keeps messages received before the connection closed readable, and doesn't fail when sending on a closed connection.
- [ ] Holds messages received after the handshake until the receiver of the authenticated connection is set.
- [ ] Limits the size of queued or held messages (a local policy, the Swift implementation estimates their memory, 4 MiB by default):
      Exceeding it during the handshake fails it with `invalidMessage`, and afterwards closes the connection.
- [ ] Computes proof data with the [canonical encoding](#canonical-encoding), and reproduces the [test vectors](#test-vectors).
- [ ] Appends a provided channel binding to the proof data of the shared key and signature methods, and nothing otherwise.
- [ ] Handles unknown identities like wrong keys (random key for shared keys, key lookup after the proof and a substitute key for signatures).
- [ ] Rejects a `hello` message with the own nonce with `invalidMessage` (shared key and signature methods).
- [ ] Compares tokens and authentication codes in constant time.
- [ ] Uses a cryptographically secure random generator for nonces and substitute keys.
