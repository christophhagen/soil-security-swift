# Extension Ideas

This document collects ideas for features that are not part of SoilSecurity, but can be built on its public interfaces.
They are suggestions for applications with specific needs, not a specification or a plan:
None of them are scheduled, and the outlined approaches are only starting points.
If one of them turns out to be commonly needed, it may be considered for the package. Please open an issue to discuss it first, see [contributing](../CONTRIBUTING.md).

Extensions which change the handshakes or the frames (e.g. custom methods or ciphers) only work between components that use the same extension.
Both sides must be configured to match, just like the built-in methods, see [versions and key renewal](../Readme.md#versions-and-key-renewal).

## Overview

| Idea | Possible starting point |
| --- | --- |
| [Signed tokens](#signed-tokens) | `TokenVerification(validate:)`, `SigningKey`, `VerificationKey` |
| [Certificates](#certificates) | A custom `AuthenticationMethod` with `proofData`, or a custom `EncryptionMethod` |
| [Post-quantum key exchange](#post-quantum-key-exchange) | A custom `EncryptionMethod`, which returns the combined secret |
| [Limits for authenticated components](#limits-for-authenticated-components) | Wrappers of connections or storages, with `RateLimiter`, `MessageSize` and `SecurityEvent.custom` |
| [Session lifetime and revocation](#session-lifetime-and-revocation) | Closing connections by identity, `DynamicAccessControl`, `Identity.attributes` |
| [Other authorization models](#other-authorization-models) | A custom `AccessControl` |
| [Channel bindings of other transports](#channel-bindings-of-other-transports) | `ChannelBound` |
| [Integrity without confidentiality](#integrity-without-confidentiality) | A custom `FrameCipher` |

## Signed tokens

Tokens could carry their own claims, such as an expiry, scopes and an audience, signed by an issuer.
The verifying side would then only need the public key of the issuer, instead of a list of valid tokens.
A validation closure for `TokenVerification(validate:)` could check the signature with a `VerificationKey`,
reject expired tokens or tokens for a different audience, and return an `Identity` with the scopes of the token.

## Certificates

An issuer could sign the public keys of components, so that a side only needs to trust the issuer, instead of knowing every key.
A custom `AuthenticationMethod` could send the certificate along with a signature over `proofData`,
or a custom `EncryptionMethod` could do the same during the key exchange.
Expiry and revocation of certificates would need to be considered as well.

## Post-quantum key exchange

A hybrid key exchange (e.g. X25519 combined with ML-KEM) could protect recorded connections against future quantum computers.
A custom `EncryptionMethod` could perform both exchanges and return a secret derived from both results,
so that the connection stays secure as long as one of the two algorithms is unbroken.

## Limits for authenticated components

Authenticated components could still send too many or too large messages, or create too many subscriptions.
Wrappers of connections or storages could enforce limits per identity with `RateLimiter` and `MessageSize`,
and report violations with `SecurityEvent.custom`.

## Session lifetime and revocation

Connections stay authenticated until they are closed. An application could limit their lifetime,
e.g. with an expiry in `Identity.attributes`, and close all connections of an identity when its credentials are revoked.
`DynamicAccessControl` could reduce the permissions of an open connection without closing it.

## Other authorization models

Access policies are based on paths. Other models, such as permissions depending on the time,
on the written values or on attributes of the identity, could be implemented as a custom `AccessControl`.

## Channel bindings of other transports

Authentication can be bound to the encryption of SoilEncryption. Other transports with their own encryption
(e.g. TLS with its exporters) could provide a channel binding through `ChannelBound`,
so that the authentication can't be relayed to a different connection.

## Integrity without confidentiality

Some deployments might want frames that intermediaries can read (e.g. for inspection or debugging), but not modify.
A custom `FrameCipher` with HMAC-SHA256 could provide this, as outlined in
[the encryption guide](Encryption.md#integrity-without-confidentiality).
