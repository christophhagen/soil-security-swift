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

- **No negotiation.** Both sides are configured with matching methods and ciphers in advance. Nothing is advertised.
- **No fixed roles.** Every method has the same interface on both sides. Both sides perform the same steps.
- **Common procedure.** A method only exchanges handshake frames and returns a shared secret.
  The key derivation, key confirmation and frame encryption are the same for all methods.

The encryption requires a frame connection which delivers frames reliably and in order, as all SOIL transports do.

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

If a received frame can't be decrypted, the connection must be closed, and no further frames may be decrypted.
This detects modified, dropped, replayed and reordered frames.
A side must close the connection instead of sending a frame with the counter 2^64 − 1.

Keys are not renewed during a connection. A side must close the connection instead of encrypting more data with a key
than the limit of the cipher, and a new connection must be established:

| Cipher | Limit per key (plaintext) |
| --- | --- |
| ChaCha20-Poly1305 | None, other than the counter |
| AES-256-GCM | 2^38 bytes (256 GiB), similar to TLS 1.3 ([RFC 8446, section 5.5](https://www.rfc-editor.org/rfc/rfc8446#section-5.5)) |

Received frames are held until the receiver of the connection is set, up to the same byte limit (of the decrypted frames).
If more frames arrive, the connection is closed. The limit is a local policy, which doesn't need to match the remote side,
but it should be larger than the largest expected frame.

## Methods

All methods use X25519 ([RFC 7748](https://www.rfc-editor.org/rfc/rfc7748)) with a new key pair for each handshake.
An all-zero X25519 result, or a frame with an unexpected size, fails with `invalidFrame`.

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

## Security events

| Event | When |
| --- | --- |
| `encryptionFailed(reason)` | The handshake failed |
| `protocolViolation(reason)` | A received frame could not be decrypted (reported once) |
| `limitExceeded(identity, limit)` | Too many frames were held before the receiver was set, or a key reached the limit of its cipher (reported once) |

Events must never contain secrets.

## Implementing new methods

- Send fresh random data from each side (e.g. an ephemeral public key), so that the keys are unique for each connection.
- Fail with `invalidCredentials` if the remote side failed to authenticate, and with `invalidFrame` for unexpected frames.
- Bind signatures to a unique label and the ephemeral data of both sides.
- Never wait for a frame that the remote side only sends conditionally, unless the condition is known from a previous frame.
