import Crypto
import Foundation

/*
 Key exchange (symmetric, both sides perform the same steps):

 1. Each side: The public key of a new X25519 key pair (32 bytes)
 2. The secret is the X25519 shared secret.
 */

/**
 Encryption with keys from an ephemeral key exchange (X25519), without authentication.

 Both sides use this method. The keys are unique for each connection, and can't be recovered later (forward secrecy).
 The method protects against passive eavesdroppers, but not against an active attacker in the middle of the connection,
 since neither side is authenticated.
 Use ``SharedKeyEncryption`` or ``SignatureEncryption`` to also authenticate the remote side.
 */
public struct KeyExchangeEncryption: EncryptionMethod {

    public init() { }

    public func exchangeKeys(_ handshake: EncryptionHandshake) async throws -> SymmetricKey {
        let key = EphemeralKey()
        try await handshake.send(key.publicKey)
        let remoteKey = try await handshake.receive(count: EphemeralKey.size)
        return SymmetricKey(data: try key.sharedSecret(with: remoteKey))
    }
}
