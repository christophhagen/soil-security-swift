import Crypto
import Foundation

/**
 An X25519 key pair, which is created for a single handshake, so that the secrets of past connections
 can't be recovered with long-term keys (forward secrecy).
 */
struct EphemeralKey {

    /// The size of the public keys
    static let size = 32

    private let key = Curve25519.KeyAgreement.PrivateKey()

    /// The public key to send to the remote side
    var publicKey: Data {
        key.publicKey.rawRepresentation
    }

    /**
     Compute the secret shared with the remote side.
     - Parameter remoteKey: The public key of the remote side
     - Returns: The shared secret (32 bytes)
     - Throws: ``EncryptionError/invalidFrame`` if the public key is invalid, or results in an all-zero secret
     */
    func sharedSecret(with remoteKey: Data) throws(EncryptionError) -> Data {
        guard let remoteKey = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: remoteKey),
              let secret = try? key.sharedSecretFromKeyAgreement(with: remoteKey) else {
            throw .invalidFrame
        }
        let data = secret.withUnsafeBytes { Data($0) }
        // Low-order points result in an all-zero secret, which an attacker could force
        guard data.contains(where: { $0 != 0 }) else {
            throw .invalidFrame
        }
        return data
    }
}
