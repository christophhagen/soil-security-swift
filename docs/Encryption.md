# SOIL Encryption: Implementation Guide

This document specifies the encryption of the `SoilEncryption` module,
so that implementations in other languages can interoperate with the Swift implementation.

The key words "must", "must not", "should" and "may" are used as in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119).

## Overview

Encryption is applied to the frames of a connection, right after the connection is established,
and before the connection is used for anything else.
It's a separate layer between the transport and the message encoding, which wraps a frame connection,
and provides a frame connection:

```
Transport (frames) → Encryption → Encrypted connection (frames) → Encoding (messages) → ...
```

The design follows the same principles as the [authentication](Authentication.md):

- **No negotiation.** Both sides are configured with matching methods and ciphers in advance. Nothing is advertised,
  and protocol versions are not identified, by design. Mismatches fail with generic errors (`keyMismatch` or `invalidFrame`),
  since matching the two sides is part of the system architecture, see [versions and key renewal](../Readme.md#versions-and-key-renewal).
- **No key renewal.** Keys are only used for one connection. Components establish a new connection to use new keys.
- **No fixed roles.** Every method has the same interface on both sides. Both sides perform the same steps.
- **Common procedure.** A method only exchanges handshake frames and returns a shared secret.
  The key derivation, key confirmation and frame encryption are the same for all methods.

The encryption requires a frame connection which delivers frames reliably and in order, as all SOIL transports do.

### Comparison with transport encryption

SOIL encryption is independent of the encryption of the transport, such as TLS for websockets (`wss://`) or HTTPS.
Both protect the confidentiality and integrity of the data, but at different layers, and with different trust models:

| | SOIL encryption | Transport encryption (TLS, `wss://`) |
| --- | --- | --- |
| Protected range | End-to-end between the two SOIL endpoints, through any proxies, load balancers or relays which forward frames | One transport hop, which ends at the first TLS-terminating proxy or load balancer |
| Protected data | Only the content of the SOIL frames | Everything sent over the TCP connection, including the HTTP upgrade request (URL, headers, cookies), and the websocket framing, pings and close messages |
| Transports | Any frame connection, also transports without TLS support | Only transports built on TLS |
| Server authentication | Pre-configured keys: shared keys, or pinned public keys (Ed25519) | Certificates, usually issued by a certificate authority, and checked against the host name |
| Client authentication | Shared keys or signatures with the encryption, or any [authentication](Authentication.md) over the encrypted connection | Rarely used client certificates, otherwise left to the application |
| Negotiation | None by design: versions, method and cipher are configured on both sides, mismatches fail with `keyMismatch` or `invalidFrame` | Versions, ciphers and key agreements are negotiated |
| Forward secrecy | Yes (ephemeral X25519 for each connection) | Yes (always with TLS 1.3) |
| Key renewal | None by design, the connection is closed when a key reaches the limit of its cipher, and a new connection uses new keys | Yes (`KeyUpdate` in TLS 1.3) |
| Truncation | Detected with an encrypted [close frame](#closing) | Detected with `close_notify` |
| Channel binding | Provided automatically to the [authentication](Authentication.md#channel-binding) | Only if the transport implements `ChannelBound` (e.g. with a TLS exporter) |
| Availability | Requires an implementation of this specification on both sides | Built into operating systems, browsers and servers, and widely analyzed |
| Visible to observers | Frame sizes (plaintext + 16 bytes), timing, and the websocket handshake | Packet sizes and timing |

Both can be combined, in which case each frame is encrypted twice. Recommendations:

- **Use TLS** for all connections over untrusted networks, where the transport supports it.
  It also protects the transport metadata (e.g. URLs, headers and cookies), which SOIL encryption doesn't cover.
- **Add SOIL encryption** on top of TLS, if the frames pass through intermediaries which terminate TLS but must not read or modify the data,
  or if the endpoints should authenticate each other with pinned keys instead of certificates.
- **Use SOIL encryption alone** for transports without TLS (e.g. unencrypted `ws://` connections in local networks, or custom transports).
  Prefer a method which authenticates at least one side, since the key exchange alone only protects against passive eavesdroppers.

In browsers, SOIL encryption always runs on top of TLS, since the Web Crypto API is only available on `https://` pages (or `localhost`),
which can only open `wss://` connections.

### Binary frames

Encrypted frames (and the handshake frames) are arbitrary bytes, which are generally not valid UTF-8.
The transport must deliver them unchanged as binary data. For websockets, an encrypted connection must use
binary messages (e.g. `WebSocketConfiguration(messageType: .binary)` of soil-websocket-swift), also if the
encoding over the encrypted connection is JSON. With text messages, browsers close the connection
when they receive an encrypted frame, since it's not valid UTF-8.

## Procedure

1. **Method.** Both sides perform the [method](#methods), which exchanges unencrypted handshake frames,
   and results in a shared secret. All sent and received handshake frames are recorded.
2. **Key derivation.** Both sides derive the keys from the secret and the recorded frames, see [key derivation](#key-derivation).
3. **Confirmation.** Each side sends an encrypted frame with an empty payload (the first frame of its direction),
   and then receives the next frame, which must decrypt to an empty payload. Otherwise, the handshake fails with `keyMismatch`.
4. All further frames are [encrypted](#frames).

Each side must send all frames of a step before waiting for frames of the remote side, so that the handshake doesn't deadlock.
The handshake fails if the connection is closed, or a timeout is reached (10 seconds by default).
The total size of the received frames queued during the handshake is limited (4 MiB by default, configurable with `maxHeldBytes`),
more frames fail it with `invalidFrame`.
After every failure, the connection is closed, without notifying the remote side.

## Key derivation

The input is the secret of the method, the frames sent by this side (*local frames*), and the frames received (*remote frames*).

1. Encode the local frames and the remote frames each as a list of data values with the
   [canonical encoding](Authentication.md#canonical-encoding-and-proofs), resulting in *L* and *R*.
2. If *L* equals *R*, fail with `invalidFrame`. This detects frames reflected back to their sender.
3. Order the two encodings lexicographically by their bytes: The smaller is *first*, the other *second*.
   The side whose frames come first is the *first* side.
4. Compute the salt:
   ```
   salt = SHA-256(canonical(list(string("SOIL-encryption"), data(first), data(second))))
   ```
5. Derive with HKDF-SHA256 (RFC 5869), with the secret as input key material, and the salt:

   | Info (UTF-8) | Length | Use |
   | --- | --- | --- |
   | `SOIL-encryption first` | 44 bytes | Key (first 32 bytes) and initial nonce (last 12 bytes) of frames sent by the first side |
   | `SOIL-encryption second` | 44 bytes | Key and initial nonce of frames sent by the second side |
   | `SOIL-encryption binding` | 32 bytes | The channel binding, which is identical on both sides and unique for each connection |
   | `SOIL-encryption first close` | 32 bytes | Close key of the first side, see [closing](#closing) |
   | `SOIL-encryption second close` | 32 bytes | Close key of the second side |

The channel binding is used by the [authentication](Authentication.md#channel-binding) over the encrypted connection,
so that the authentication proofs are only valid on this connection.

## Frames

Each direction has a counter, which starts at 0 with the confirmation frame, and is incremented for each frame.
The nonce of a frame is the initial nonce of the direction, where the last 8 bytes are XORed with the counter (big-endian).
Counters are not transmitted.

An encrypted frame is the ciphertext followed by the 16-byte authentication tag, without associated data:

| Cipher | Algorithm |
| --- | --- |
| ChaCha20-Poly1305 (default) | [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439) |
| AES-256-GCM | NIST SP 800-38D |

Ciphers are not negotiated, so both sides must be configured with the same cipher.
A side with a different cipher fails in the confirmation with `keyMismatch`.

**JavaScript clients.** ChaCha20-Poly1305 is not available in the Web Crypto API of browsers (only in Node.js, with `node:crypto`),
while AES-256-GCM, HKDF-SHA256 and SHA-256 are available everywhere. A server which accepts JavaScript clients must therefore
use AES-256-GCM (`cipher: .aesGCM` in Swift). X25519 is available in recent browsers (about Chrome 133, Firefox 130, Safari 17 and later)
and Node.js 22, which are required for the encryption.

If a received frame can't be decrypted (neither as a data frame, nor as the [close frame](#closing)),
the connection must be closed, and no further frames may be decrypted.
This detects modified, dropped, replayed and reordered frames.
A side must close the connection instead of sending a data frame with the counter 2^64 − 1, which is reserved for the close frame.

Keys are not renewed during a connection. A side must close the connection instead of encrypting more data with a key
than the limit of the cipher, and a new connection must be established, e.g. by reconnecting automatically
(see [key renewal](../Readme.md#key-renewal)):

| Cipher | Limit per key (plaintext) |
| --- | --- |
| ChaCha20-Poly1305 | None, other than the counter |
| AES-256-GCM | 2^38 bytes (256 GiB), similar to TLS 1.3 ([RFC 8446, section 5.5](https://www.rfc-editor.org/rfc/rfc8446#section-5.5)) |

Received frames are held until the receiver of the connection is set, up to the same byte limit (of the decrypted frames).
If more frames arrive, the connection is closed. The limit is a local policy, which doesn't need to match the remote side,
but it should be larger than the largest expected frame.

## Closing

A side closes an encrypted connection by sending a *close frame*, and then closing the transport,
so that the remote side can distinguish a regular close from a connection which was cut off
(e.g. by an attacker who drops the last frames and closes the transport), similar to `close_notify` in TLS.

The close frame is an empty payload, encrypted with the close key of the direction (see [key derivation](#key-derivation)),
and the nonce of the next counter, which it uses up like any other frame. It's 16 bytes long (only the tag).
The close frame may use the counter 2^64 − 1, and is not counted towards the byte limit of the cipher,
so that a connection can always be closed. No frames are sent after the close frame.

A received frame which can't be decrypted with the key of the direction is decrypted with the close key and the same nonce.
If this succeeds, and the payload is empty, it's the close frame. Since the close frame has its own key,
it can't be forged, or confused with an empty data frame, and since it uses the next counter,
it can't be decrypted if any frame before it was dropped.

- **Sending.** A side should send the close frame whenever it closes an established connection,
  also when a key reaches the limit of its cipher. It must wait until the close frame is transmitted before closing the transport.
- **Receiving.** All frames before the close frame are delivered. The receiver then closes the transport, without sending its own close frame,
  since closing the transport ends both directions. A frame after the close frame is a protocol violation.
- **Truncation.** If the transport is closed before the close frame of the remote side was received,
  the connection is *truncated*: The last frames of the remote side may be missing.
  This can't be distinguished from a failure of the transport, so it's not reported as a security event,
  but it must be available to the application (`closeState` in Swift).
- **Failures.** A side which closes the connection due to an invalid frame, or too many held frames, doesn't send a close frame.
  A failed handshake also closes the connection without a close frame.

The transport must deliver all received frames before it reports that the connection is closed,
otherwise a close frame could be processed after the close, and the connection would appear truncated.

The close frame only proves that the remote side intentionally stopped sending after its last frame.
It doesn't confirm that the remote side received or processed the frames of this side.

| State (`closeState`) | Meaning |
| --- | --- |
| `open` | The connection is open |
| `closedLocally` | This side closed the connection, and sent its close frame |
| `closedByRemote` | The close frame of the remote side was received, so all of its frames were received |
| `truncated` | The connection was closed without the close frame of the remote side, or by this side due to a failure |

## Methods

All methods use X25519 ([RFC 7748](https://www.rfc-editor.org/rfc/rfc7748)) with a new key pair for each handshake.
An all-zero X25519 result, or a frame with an unexpected size, fails with `invalidFrame`.

X25519 is the only key agreement. ECDH with P-256 is not supported, and will not be added, since the use of P-256 is deprecated
(see the [signature algorithms](Authentication.md#signature-algorithms)).

### Key exchange

1. Each side sends its public key (32 bytes).
2. Each side receives the public key of the remote side (32 bytes).
3. The secret is the X25519 result (32 bytes).

Neither side is authenticated.

### Shared key

The same as the key exchange, but the secret is the X25519 result, followed by the shared key.
A side with a different key fails in the confirmation with `keyMismatch`.

### Signature

1. Each side sends one byte of flags, followed by its public key (33 bytes).
   The flags are `0x01` if the side signs its key, and `0x00` otherwise. Other flags fail with `invalidFrame`.
2. Each side receives the frame of the remote side (33 bytes).
3. If this side verifies the remote side, but the remote side doesn't sign, fail with `invalidCredentials`.
4. If this side signs, it sends the signature (one frame) over:
   ```
   canonical(list(string("SOIL-signature-encryption"), data(local public key), data(remote public key)))
   ```
5. If the remote side signs, receive its signature (one frame), also if this side doesn't verify it.
   If this side verifies the remote side, check the signature over the data with the public keys swapped,
   and fail with `invalidCredentials` if it's invalid.
6. The secret is the X25519 result (32 bytes).

The signature algorithms are the same as for the [signature authentication](Authentication.md#signature-algorithms).
New deployments should use Ed25519, since P-256 signing keys are deprecated.

## Security events

| Event | When |
| --- | --- |
| `encryptionFailed(reason)` | The handshake failed |
| `protocolViolation(reason)` | A received frame could not be decrypted, or followed the close frame (reported once) |
| `limitExceeded(identity, limit)` | Too many frames were held before the receiver was set, or a key reached the limit of its cipher (reported once) |

Events must never contain secrets.

## Implementing new methods

- Send fresh random data from each side (e.g. an ephemeral public key), so that the keys are unique for each connection.
- Fail with `invalidCredentials` if the remote side failed to authenticate, and with `invalidFrame` for unexpected frames.
- Bind signatures to a unique label and the ephemeral data of both sides.
- Never wait for a frame that the remote side only sends conditionally, unless the condition is known from a previous frame.

## Integrity without confidentiality

Some deployments need frames that are protected against modification but readable by intermediaries
(e.g. for inspection, logging or debugging). This is not part of this specification, since the ciphers above protect integrity
at about the same cost, but it can be built with a custom cipher (`FrameCipher` in Swift). The cipher sends the frame unencrypted,
followed by a tag over the nonce and the frame:

```
frame = payload ‖ HMAC-SHA256(key, nonce ‖ payload)
```

Everything else stays the same: the methods, key derivation, key confirmation, counters, [close frame](#closing) and channel binding.
The protection against modified, dropped, replayed, reordered and truncated frames is the same as with the ciphers above, since:

- **The tag covers the nonce.** The nonce contains the counter, so a frame is only valid at its position in its direction.
  A tag over the payload alone would allow replayed and reordered frames.
- **Each key gets its own tag.** The confirmation frame and the close frame have empty payloads, which are told apart only by the key of the direction and the close key.
- **Tags are checked in constant time.** `isValidAuthenticationCode` in Swift does this.

In Swift:

```swift
struct IntegrityOnlyCipher: FrameCipher {

    private static let tagSize = 32

    func seal(_ frame: Data, key: SymmetricKey, nonce: Data) throws -> Data {
        frame + Data(HMAC<SHA256>.authenticationCode(for: nonce + frame, using: key))
    }

    func open(_ frame: Data, key: SymmetricKey, nonce: Data) throws -> Data {
        guard frame.count >= Self.tagSize else {
            throw CryptoKitError.authenticationFailure
        }
        let payload = frame.dropLast(Self.tagSize)
        let tag = frame.suffix(Self.tagSize)
        guard HMAC<SHA256>.isValidAuthenticationCode(tag, authenticating: nonce + payload, using: key) else {
            throw CryptoKitError.authenticationFailure
        }
        return Data(payload)
    }
}

let connection = try await transport.encrypt(using: SignatureEncryption(remoteKey: serverKey), cipher: IntegrityOnlyCipher())
```

HMAC-SHA256 has no practical limit per key, so the default `byteLimit` (no limit) applies. Each frame is 32 bytes larger.
HMAC-SHA256 is also available in the Web Crypto API of browsers.

Considerations:

- **Everything is visible.** Observers can read all frames after the handshake, including the messages of the
  [authentication](Authentication.md). Never use it with token authentication, since the token would be sent in plain text.
  The proofs of the shared key and signature methods don't reveal the keys, but the identities are visible.
- **The handshake is unchanged.** The key exchange still provides the keys and the channel binding, which are never transmitted,
  so the methods authenticate the sides in the same way, and an attacker in the middle still can't modify frames.
- **Both sides must use the same cipher.** Ciphers are not negotiated, so a side with a different cipher fails the confirmation with `keyMismatch`.
  Implementations in other languages must implement the cipher as well, so the format (tag algorithm, tag size, order of nonce and payload)
  must be agreed between the deployments.

## Test vectors

All values are hexadecimal. The vectors are checked by the Swift test suite (`EncryptionTestVectorTests`),
which also checks that the Swift implementation decrypts the frames of both sides.

### Inputs

The two sides use the X25519 key pairs of Alice and Bob from [RFC 7748, section 6.1](https://www.rfc-editor.org/rfc/rfc7748#section-6.1),
and perform the [key exchange](#key-exchange), so each side sends one handshake frame, its public key.

| Name | Value |
| --- | --- |
| Private key of Alice | `77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a` |
| Public key of Alice | `8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a` |
| Private key of Bob | `5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb` |
| Public key of Bob | `de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f` |
| X25519 result | `4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742` |
| Shared key (for the [shared key](#shared-key) method) | `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` (bytes `0x00` to `0x1f`) |
| Payload of the second frame | `534f494c` (`SOIL` in UTF-8) |

### Frame encodings and salt

Frames of Alice, `canonical(list(data(Alice public key)))`:

```
06 0000000000000001
04 0000000000000020 8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a
```

Frames of Bob:

```
06 0000000000000001
04 0000000000000020 de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f
```

The encoding of Alice is smaller, so Alice is the *first* side, and Bob the *second* side.
Input of the salt, `canonical(list(string("SOIL-encryption"), data(Alice frames), data(Bob frames)))`:

```
06 0000000000000003
03 000000000000000f 534f494c2d656e6372797074696f6e
04 0000000000000032 060000000000000001040000000000000020
                    8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a
04 0000000000000032 060000000000000001040000000000000020
                    de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f
```

Salt (SHA-256 of the input): `46d2d87e92bfa3b494ac18c6159e9e90e07a1b92b60f40597e6e8243fef4ee52`

The salt is the same for both methods below, since the handshake frames are the same.

### Key exchange

The secret is the X25519 result.

| Value | Result |
| --- | --- |
| Key of the first side | `730f400028c69f2ced14d18b33a4bb5860e2f5477f28ab52fa05edd6a0b41038` |
| Initial nonce of the first side | `ea0cb129ae8d7add6c587b02` |
| Key of the second side | `e0931c4cc85625391f0b218a12b5f06b8529166f4b2491ff8ec1f34e636651cc` |
| Initial nonce of the second side | `b4303047711d1ab9839caa73` |
| Channel binding | `f1d6087120b6fa62fc57eac783fe6c337e1617f7d095bb38f1b3244f38f0a196` |
| Close key of the first side | `a054e63e1f0bb61b806cc25cf2afb045ee402a1136b2fe4a1709d0f66852218f` |
| Close key of the second side | `3b74691db70349169c4b58cfaca9f156d57a3c821667e3a5730f89ae603c01ff` |

Nonces of the first side:

| Counter | Nonce |
| --- | --- |
| 0 | `ea0cb129ae8d7add6c587b02` |
| 1 | `ea0cb129ae8d7add6c587b03` |
| 2^32 | `ea0cb129ae8d7adc6c587b02` |

Encrypted frames (ciphertext and tag). The frame with counter 0 is the empty confirmation frame,
the frame with counter 1 contains the payload `SOIL`, and the frame with counter 2 is the [close frame](#closing):

| Sender | Cipher | Counter | Frame |
| --- | --- | --- | --- |
| First (Alice) | ChaCha20-Poly1305 | 0 | `684e2ad68fc667553e492395e1bd479d` |
| First (Alice) | ChaCha20-Poly1305 | 1 | `540bb634c6fca79dab9140aacbfa228aae286c92` |
| First (Alice) | AES-256-GCM | 0 | `b4c11997ca58ff8bd574699cdb2e0d86` |
| First (Alice) | AES-256-GCM | 1 | `bc7036a5d67f739ca245947f8c85aa3df29fac7a` |
| Second (Bob) | ChaCha20-Poly1305 | 0 | `d66b42a1a5e0bbfdfaf5512234a7d1da` |
| Second (Bob) | ChaCha20-Poly1305 | 1 | `28981109d01c19831764a41b4fcc92891f42c359` |
| Second (Bob) | AES-256-GCM | 0 | `b176e09482c80fb32d5ee42ae17aacb6` |
| Second (Bob) | AES-256-GCM | 1 | `d07699641782f5b8a41d1d9c4af56ff4c78a5e03` |
| First (Alice) | ChaCha20-Poly1305 | 2 (close) | `3509a453425e6bbe22991205d1abb73b` |
| First (Alice) | AES-256-GCM | 2 (close) | `c2542c79c252ef116b4802cd04290694` |
| Second (Bob) | ChaCha20-Poly1305 | 2 (close) | `a03df1075cc94e9b1671a379da86ca42` |
| Second (Bob) | AES-256-GCM | 2 (close) | `097b62eaf55d7a919531410f38096f30` |

### Shared key

The secret is the X25519 result, followed by the shared key (64 bytes).

| Value | Result |
| --- | --- |
| Key of the first side | `d712ea9b1cdf9dabcc13a8212e06e0d4052b2eab33ec35519c9df8d8f9f8211d` |
| Initial nonce of the first side | `c270d31f62af7357b733c4a0` |
| Key of the second side | `9fd7cffd3535a7184f8097a13bc97ddba0af36d76e26da06c1fbb029e87b6d21` |
| Initial nonce of the second side | `2280239a6eeda4ccf2698bb8` |
| Channel binding | `8b4cead12fd8b8984f6e392f356a44bdb47dd3540fb90dae25f06d19f0269d96` |
| Close key of the first side | `2cf74ae6437155e54cc137c3d04080fb8cf83c53ec2d4fd60a783fca41fe0ae5` |
| Close key of the second side | `f61038bdc50d5a621c6828cc490db2adca3145fd052919ead9cb6154f053e7b8` |

| Sender | Cipher | Counter | Frame |
| --- | --- | --- | --- |
| First (Alice) | ChaCha20-Poly1305 | 0 | `0453db23532b131d1e3a8b7998f2125f` |
| First (Alice) | ChaCha20-Poly1305 | 1 | `1212a8c4793c5b6c44775b8504baddf7d9193a05` |
| First (Alice) | AES-256-GCM | 0 | `60968acd38b23192a1aa903198043038` |
| First (Alice) | AES-256-GCM | 1 | `91ad8bb7980fdd5a35e30ec9add9eb74bd86993a` |
| Second (Bob) | ChaCha20-Poly1305 | 0 | `46be8779cb7f53762fd3ae438b339876` |
| Second (Bob) | ChaCha20-Poly1305 | 1 | `ce4e2fd50a24781dc718640dd55ff6cc28f0b068` |
| Second (Bob) | AES-256-GCM | 0 | `cd4adddb33911457a0e35ef37f7ac7f3` |
| Second (Bob) | AES-256-GCM | 1 | `982d5785870641ab34b5766de928ba0484f0e362` |
| First (Alice) | ChaCha20-Poly1305 | 2 (close) | `80d898365d74d8db80f5fbc8ef651c24` |
| First (Alice) | AES-256-GCM | 2 (close) | `d3cc82907ffae3cd4336966440695feb` |
| Second (Bob) | ChaCha20-Poly1305 | 2 (close) | `f99da92a92f7df75865e960ba2e5d049` |
| Second (Bob) | AES-256-GCM | 2 (close) | `0a5853887c50580afe05dd667d8dadd4` |
