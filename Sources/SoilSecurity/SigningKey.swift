import Crypto
import Foundation

/**
 A key which signs data, e.g. to prove the identity of a client, or to issue tokens.

 Conformances are provided for `Curve25519.Signing.PrivateKey`, `P256.Signing.PrivateKey` and ``HMACKey``.
 P256 keys are deprecated, and only supported for existing deployments. Use Curve25519 (Ed25519) keys instead.
 Other keys (e.g. keys in a Secure Enclave) can be used by implementing the protocol.
 */
public protocol SigningKey: Sendable {

    /**
     Sign data.
     - Parameter data: The data to sign
     - Returns: The signature
     */
    func sign(_ data: Data) throws -> Data
}

/**
 A key which verifies signatures, e.g. the public key of a client.

 Conformances are provided for `Curve25519.Signing.PublicKey`, `P256.Signing.PublicKey` and ``HMACKey``.
 P256 keys are deprecated, and only supported for existing deployments. Use Curve25519 (Ed25519) keys instead.
 */
public protocol VerificationKey: Sendable {

    /**
     Check a signature.
     - Parameter signature: The signature to check
     - Parameter data: The signed data
     - Returns: `true`, if the signature is valid
     */
    func verify(_ signature: Data, for data: Data) -> Bool
}

/**
 A symmetric key, which signs and verifies data with HMAC-SHA256.

 Use it where both sides can share a secret, e.g. for a server which issues and verifies its own tokens.
 */
public struct HMACKey: SigningKey, VerificationKey {

    private let key: SymmetricKey

    /**
     Create a key.
     - Parameter key: The secret key, which should have at least 32 random bytes
     */
    public init(_ key: SymmetricKey) {
        self.key = key
    }

    /**
     Create a key.
     - Parameter data: The secret key, which should have at least 32 random bytes
     */
    public init(data: Data) {
        precondition(!data.isEmpty, "The key must not be empty")
        self.key = SymmetricKey(data: data)
    }

    public func sign(_ data: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: data, using: key))
    }

    public func verify(_ signature: Data, for data: Data) -> Bool {
        // Constant time comparison
        HMAC<SHA256>.isValidAuthenticationCode(signature, authenticating: data, using: key)
    }
}

extension Curve25519.Signing.PrivateKey: SigningKey {

    public func sign(_ data: Data) throws -> Data {
        try signature(for: data)
    }
}

extension Curve25519.Signing.PublicKey: VerificationKey {

    public func verify(_ signature: Data, for data: Data) -> Bool {
        isValidSignature(signature, for: data)
    }
}

extension P256.Signing.PrivateKey: SigningKey {

    public func sign(_ data: Data) throws -> Data {
        try signature(for: data).rawRepresentation
    }
}

extension P256.Signing.PublicKey: VerificationKey {

    public func verify(_ signature: Data, for data: Data) -> Bool {
        guard let signature = try? P256.Signing.ECDSASignature(rawRepresentation: signature) else {
            return false
        }
        return isValidSignature(signature, for: data)
    }
}
