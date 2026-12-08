import Crypto
import Foundation

/*
 Shared key encryption (symmetric, both sides perform the same steps):

 1. Each side: The public key of a new X25519 key pair (32 bytes)
 2. The secret is the X25519 shared secret, followed by the shared key.

 The shared key is never transmitted. A side with a different key derives different keys,
 which is detected when the keys are confirmed.
 */

/**
 Encryption with keys from an ephemeral key exchange (X25519), authenticated by a key shared by both sides.

 Both sides use this method with the same key. Only a remote side which knows the key can derive the keys,
 so both sides are authenticated, and the keys can't be recovered later, even with the shared key (forward secrecy).
 A remote side with a different key fails with ``EncryptionError/keyMismatch``.

 Keys must have high entropy (e.g. 32 random bytes).
 */
public struct SharedKeyEncryption: EncryptionMethod {

    private let key: Data

    /**
     Encrypt with a key shared with the remote side.
     - Parameter key: The shared key, which should have at least 32 random bytes
     */
    public init(key: Data) {
        precondition(!key.isEmpty, "The key must not be empty")
        self.key = key
    }

    /**
     Encrypt with a key shared with the remote side.
     - Parameter key: The shared key, which should have at least 32 random bytes
     */
    public init(key: SymmetricKey) {
        self.init(key: key.withUnsafeBytes { Data($0) })
    }

    public func exchangeKeys(_ handshake: EncryptionHandshake) async throws -> SymmetricKey {
        let ephemeral = EphemeralKey()
        try await handshake.send(ephemeral.publicKey)
        let remoteKey = try await handshake.receive(count: EphemeralKey.size)
        return SymmetricKey(data: try ephemeral.sharedSecret(with: remoteKey) + key)
    }
}
