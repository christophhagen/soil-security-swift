import Crypto
import Foundation
import Soil
import SoilSecurity

/*
 Signature encryption (one-way or mutual, both sides perform the same steps):

 1. Each side: One byte with flags (`0x01`, if the side signs, otherwise `0x00`),
    followed by the public key of a new X25519 key pair (32 bytes)
 2. Each side which signs: The signature over the canonical encoding of the label "SOIL-signature-encryption",
    the public key of the sender, and the public key of the receiver.
 3. The secret is the X25519 shared secret.

 A side reads the signature of the remote side if it is announced, also if it doesn't verify it,
 so that no frames are left over, and no side waits for a signature that is never sent.
 */

/// The label of the signatures
private let signatureLabel = "SOIL-signature-encryption"

/// The flag indicating that a side signs its key
private let signsFlag: UInt8 = 0x01

/**
 Encryption with keys from an ephemeral key exchange (X25519), authenticated by signatures.

 Both sides use this method. Each side can sign its ephemeral key with a private key, verify the key of the remote side with its public key, or both.
 For example, a client can verify the public key of a server (like TLS), and then present a token with `TokenAuthentication` over the encrypted connection.
 The keys can't be recovered later, even with the private keys (forward secrecy).

 A remote side which doesn't sign its key, or signs it with a different key, fails with ``EncryptionError/invalidCredentials``.
 */
public struct SignatureEncryption: EncryptionMethod {

    private let key: (any SigningKey)?

    private let remoteKey: (any VerificationKey)?

    /**
     Sign the key of this side, and verify the key of the remote side.
     - Parameter key: The private key of this side
     - Parameter remoteKey: The public key of the remote side
     */
    public init(key: some SigningKey, remoteKey: some VerificationKey) {
        self.key = key
        self.remoteKey = remoteKey
    }

    /**
     Sign the key of this side, without verifying the remote side, e.g. on a server.
     - Parameter key: The private key of this side
     */
    public init(key: some SigningKey) {
        self.key = key
        self.remoteKey = nil
    }

    /**
     Verify the key of the remote side, without signing the key of this side, e.g. on a client.
     - Parameter remoteKey: The public key of the remote side
     */
    public init(remoteKey: some VerificationKey) {
        self.key = nil
        self.remoteKey = remoteKey
    }

    public func exchangeKeys(_ handshake: EncryptionHandshake) async throws -> SymmetricKey {
        let ephemeral = EphemeralKey()
        try await handshake.send(Data([key == nil ? 0 : signsFlag]) + ephemeral.publicKey)

        let hello = try await handshake.receive(count: 1 + EphemeralKey.size)
        let flags = hello[hello.startIndex]
        guard flags & ~signsFlag == 0 else {
            throw EncryptionError.invalidFrame
        }
        let remoteSigns = flags == signsFlag
        let localPublicKey = ephemeral.publicKey
        let remotePublicKey = Data(hello.dropFirst())
        let secret = try ephemeral.sharedSecret(with: remotePublicKey)

        if let key {
            try await handshake.send(try key.sign(signedData(localPublicKey, remotePublicKey)))
        }
        guard remoteSigns else {
            if remoteKey != nil {
                throw EncryptionError.invalidCredentials
            }
            return SymmetricKey(data: secret)
        }
        let signature = try await handshake.receive()
        if let remoteKey, !remoteKey.verify(signature, for: signedData(remotePublicKey, localPublicKey)) {
            throw EncryptionError.invalidCredentials
        }
        return SymmetricKey(data: secret)
    }

    /// The data signed by a side
    private func signedData(_ signer: Data, _ verifier: Data) -> Data {
        var data = Data()
        CanonicalEncoding.append(.list([.string(signatureLabel), .data(signer), .data(verifier)]), to: &data)
        return data
    }
}
