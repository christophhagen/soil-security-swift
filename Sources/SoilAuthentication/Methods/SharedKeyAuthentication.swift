import Foundation
import Soil
import SoilSecurity

/*
 Shared key authentication (mutual and symmetric, both sides perform the same steps):

 1. Each side: `type = "hello"`, `identity` (string), `nonce` (data, 32 random bytes)
 2. Each side: `type = "proof"`, `proof` (data), the HMAC-SHA256 code with the key shared by both identities,
    over the canonical encoding of the label "SOIL-shared-key", the identity of the sender, the identity of the receiver,
    the nonce of the sender, the nonce of the receiver, and the channel binding (only if provided).
 3. Both sides confirm the result (`accepted` or `rejected`).

 The order of the values differs for both sides, so a proof can't be reflected back to its sender.
 A side rejects a `hello` with its own nonce (`invalidMessage`), since the values of both sides would be equal,
 e.g. if an attacker reflects the messages of a side back to it.
 */

/// The label of the proofs
private let proofLabel = "SOIL-shared-key"

/**
 Mutual authentication with a key shared by the two sides of a connection.

 Both sides use this method, and prove to each other that they know the key, without transmitting it.
 Each side has an identity, and selects the key based on the identity of the remote side,
 so that a server can have a different key for each client, and clients can verify the identity of the server.

 Unknown identities are handled like wrong keys, so that the remote side can't find out which identities exist.
 The key lookup should take the same time for known and unknown identities, so that they can't be distinguished by timing.
 The handshake only authenticates the start of the connection, so use an encrypted connection to also protect the connection afterwards.
 With a channel binding, the proofs are only valid on that encrypted connection, so the remote side is authenticated
 even if the encryption doesn't authenticate it (e.g. with an ephemeral key exchange).
 The channel binding of an `EncryptedConnection` is used automatically by its `authenticate(using:encoding:)`.
 Keys must have high entropy (e.g. 32 random bytes), since the proofs allow guessing the key offline.
 */
public struct SharedKeyAuthentication: AuthenticationMethod {

    private let identity: String

    private let keys: @Sendable (String) async throws -> Data?

    /**
     Authenticate with keys for multiple remote identities, e.g. on a server.
     - Parameter identity: The identity of this side
     - Parameter keys: Returns the key shared with a remote identity, or `nil` for unknown identities
     */
    public init(identity: String, keys: @escaping @Sendable (_ remoteIdentity: String) async throws -> Data?) {
        self.identity = identity
        self.keys = keys
    }

    /**
     Authenticate with a key shared with a single remote identity, e.g. on a client.
     - Parameter identity: The identity of this side
     - Parameter key: The key shared with the remote side, which should have at least 32 random bytes
     - Parameter remoteIdentity: The required identity of the remote side
     */
    public init(identity: String, key: Data, remoteIdentity: String) {
        precondition(!key.isEmpty, "The key must not be empty")
        self.init(identity: identity) { $0 == remoteIdentity ? key : nil }
    }

    /// Prove the identity of this side, and check the proof of the remote side
    public func authenticate(_ handshake: AuthenticationHandshake) async throws -> Identity? {
        let nonce = SecureRandom.bytes(nonceSize)
        try await handshake.send(HandshakeMessage("hello", ["identity": .string(identity), "nonce": .data(nonce)]))

        let hello = try await handshake.receive("hello")
        let remoteIdentity = try hello.string("identity")
        let remoteNonce = try hello.data("nonce", count: nonceSize)
        // A reflected hello would make the proofs of both sides identical
        guard remoteNonce != nonce else {
            throw AuthenticationError.invalidMessage
        }
        let knownKey = try await keys(remoteIdentity).flatMap { $0.isEmpty ? nil : $0 }

        // Continue with a random key for unknown identities, which the remote side can't distinguish from a wrong key
        let key = HMACKey(data: knownKey ?? SecureRandom.bytes(32))
        let local = (identity: Value.string(identity), nonce: Value.data(nonce))
        let remote = (identity: Value.string(remoteIdentity), nonce: Value.data(remoteNonce))
        let proof = key.sign(proofData(proofLabel, local.identity, remote.identity, local.nonce, remote.nonce, channelBinding: handshake.channelBinding))
        try await handshake.send(HandshakeMessage("proof", ["proof": .data(proof)]))

        let remoteProof = try await handshake.receive("proof").data("proof")
        let expected = proofData(proofLabel, remote.identity, local.identity, remote.nonce, local.nonce, channelBinding: handshake.channelBinding)
        guard key.verify(remoteProof, for: expected), knownKey != nil else {
            throw AuthenticationError.invalidCredentials
        }
        return Identity(remoteIdentity)
    }
}
