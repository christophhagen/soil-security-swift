import Crypto
import Foundation
import Soil
import SoilSecurity

/*
 Signature authentication (one-way or mutual, both sides perform the same steps):

 1. Each side: `type = "hello"`, with `identity` (string) if it proves its identity,
    and `nonce` (data, 32 random bytes) if it requires a proof of the remote side.
 2. Each side which received a nonce: `type = "proof"`, `signature` (data), over the canonical encoding of
    the label "SOIL-signature", the identity of the sender, the identity of the receiver (or null),
    the nonce of the receiver, the nonce of the sender (or null), and the channel binding (only if provided).
 3. Both sides confirm the result (`accepted` or `rejected`).

 A side rejects a `hello` with its own nonce (`invalidMessage`), since the signed data of both sides could be equal,
 e.g. if an attacker reflects the messages of a side back to it.
 */

/// The label of the signed data
private let signatureLabel = "SOIL-signature"

/// A key to check signatures of unknown identities, so that they take a similar time as wrong signatures
private let unknownIdentityKey = Curve25519.Signing.PrivateKey().publicKey

/**
 Authentication with signatures, e.g. with a `Curve25519` or `P256` key pair.

 Both sides use this method, and each side can prove its identity with a signing (private) key,
 verify the remote side with verification (public) keys, or both:

 ```swift
 // Server: Proves its identity, and verifies clients
 let server = SignatureAuthentication(identity: "server", key: serverKey, remoteKeys: { clientKeys[$0] })
 // Client: Proves its identity, and verifies the server
 let client = SignatureAuthentication(identity: "sensor", key: clientKey, remoteKeys: { $0 == "server" ? serverPublicKey : nil })
 ```

 The remote side only knows the verification keys, so it can't impersonate this side.
 Unknown identities are handled like wrong keys, so that the remote side can't find out which identities exist.
 The key lookup should take the same time for known and unknown identities, so that they can't be distinguished by timing.
 The handshake only authenticates the start of the connection, so use an encrypted connection to also protect the connection afterwards.
 With a channel binding, the proofs are only valid on that encrypted connection, so the remote side is authenticated
 even if the encryption doesn't authenticate it (e.g. with an ephemeral key exchange).
 The channel binding of an `EncryptedConnection` is used automatically by its `authenticate(using:encoding:)`.
 */
public struct SignatureAuthentication: AuthenticationMethod {

    /// Returns the verification key of a remote identity, or `nil` for unknown identities
    public typealias KeyLookup = @Sendable (_ remoteIdentity: String) async throws -> (any VerificationKey)?

    /// The identity and key to prove the identity of this side
    private let signer: (identity: String, key: any SigningKey)?

    /// The keys to verify the remote side
    private let remoteKeys: KeyLookup?

    /**
     Prove the identity of this side, and optionally verify the remote side.
     - Parameter identity: The identity of this side
     - Parameter key: The key to sign the proof, e.g. a `Curve25519.Signing.PrivateKey`
     - Parameter remoteKeys: Returns the verification key of a remote identity, if the remote side must be authenticated
     */
    public init(identity: String, key: any SigningKey, remoteKeys: KeyLookup? = nil) {
        self.signer = (identity, key)
        self.remoteKeys = remoteKeys
    }

    /**
     Only verify the remote side, without proving the identity of this side.
     - Parameter remoteKeys: Returns the verification key of a remote identity, e.g. a `Curve25519.Signing.PublicKey`
     */
    public init(remoteKeys: @escaping KeyLookup) {
        self.signer = nil
        self.remoteKeys = remoteKeys
    }

    public func authenticate(_ handshake: AuthenticationHandshake) async throws -> Identity? {
        // A nonce is only sent if a proof is required
        let nonce = remoteKeys.map { _ in SecureRandom.bytes(nonceSize) }
        var fields: [String: Value] = [:]
        fields["identity"] = signer.map { .string($0.identity) }
        fields["nonce"] = nonce.map { .data($0) }
        try await handshake.send(HandshakeMessage("hello", fields))

        let hello = try await handshake.receive("hello")
        let remoteIdentity = hello["identity"] == nil ? nil : try hello.string("identity")
        let remoteNonce = hello["nonce"] == nil ? nil : try hello.data("nonce", count: nonceSize)
        // A reflected hello would make the signed data of both sides identical
        if let nonce, let remoteNonce, nonce == remoteNonce {
            throw AuthenticationError.invalidMessage
        }
        if remoteKeys != nil, remoteIdentity == nil {
            throw AuthenticationError.invalidCredentials
        }

        let local = (identity: signer.map { Value.string($0.identity) } ?? .null, nonce: nonce.map(Value.data) ?? .null)
        let remote = (identity: remoteIdentity.map(Value.string) ?? .null, nonce: remoteNonce.map(Value.data) ?? .null)

        // Without a key, no proof is sent, and the remote side rejects this side
        if let remoteNonce, let signer {
            let signature = try signer.key.sign(proofData(signatureLabel, local.identity, remote.identity, .data(remoteNonce), local.nonce, channelBinding: handshake.channelBinding))
            try await handshake.send(HandshakeMessage("proof", ["signature": .data(signature)]))
        }

        guard let remoteKeys, let remoteIdentity, let nonce else {
            return nil
        }
        let signature = try await handshake.receive("proof").data("signature")
        let key = try await remoteKeys(remoteIdentity)
        let signed = proofData(signatureLabel, remote.identity, local.identity, .data(nonce), remote.nonce, channelBinding: handshake.channelBinding)
        // Also verify for unknown identities, so that they can't be distinguished by timing
        let isValid = (key ?? unknownIdentityKey).verify(signature, for: signed)
        guard key != nil, isValid else {
            throw AuthenticationError.invalidCredentials
        }
        return Identity(remoteIdentity)
    }
}
