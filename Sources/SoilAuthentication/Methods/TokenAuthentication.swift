import Crypto
import Foundation
import SoilSecurity

/*
 Token authentication (one-way):

 1. Presenting side: `type = "token"`, `token` (string)
 2. Both sides confirm the result (`accepted` or `rejected`).
 */

/**
 Present a token to the remote side, which checks it with ``TokenVerification``.

 The remote side is not authenticated, and the token is transmitted as is, so the token must only be sent over connections
 which encrypt it and authenticate the remote side, e.g. an `EncryptedConnection` with `SignatureEncryption(remoteKey:)`
 (or `SharedKeyEncryption`), or TLS. Over a plain connection, or encryption without authentication (`KeyExchangeEncryption`),
 an attacker can read the token, or pretend to be the remote side to obtain it.
 Use ``SharedKeyAuthentication`` or ``SignatureAuthentication`` to avoid sending the secret.
 */
public struct TokenAuthentication: AuthenticationMethod {

    private let token: String

    /**
     Create the method.
     - Parameter token: The token sent to the remote side
     */
    public init(token: String) {
        self.token = token
    }

    /// Send the token, without authenticating the remote side
    public func authenticate(_ handshake: AuthenticationHandshake) async throws -> Identity? {
        try await handshake.send(HandshakeMessage("token", ["token": .string(token)]))
        return nil
    }
}

/**
 Verify the token presented by a remote side using ``TokenAuthentication``.
 */
public struct TokenVerification: AuthenticationMethod {

    private let validate: @Sendable (String) async throws -> Identity?

    /**
     Accept a single token.

     The token is compared in constant time.
     - Parameter token: The token to accept
     - Parameter identity: The identity of components presenting the token
     */
    public init(token: String, identity: Identity) {
        precondition(!token.isEmpty, "The token must not be empty")
        // Comparing authentication codes takes constant time, also for different lengths
        let key = HMACKey(SymmetricKey(size: .bits256))
        let code = key.sign(Data(token.utf8))
        self.init { key.verify(code, for: Data($0.utf8)) ? identity : nil }
    }

    /**
     Validate tokens with a custom function, e.g. to look up the identity and scopes of a token.
     - Parameter validate: Returns the identity for a token, or `nil` to reject it.
       Tokens should be compared in constant time, e.g. by looking up a hash of the token.
     */
    public init(validate: @escaping @Sendable (_ token: String) async throws -> Identity?) {
        self.validate = validate
    }

    /// Check the token of the remote side, and return its identity
    public func authenticate(_ handshake: AuthenticationHandshake) async throws -> Identity? {
        let message = try await handshake.receive("token")
        guard let identity = try await validate(try message.string("token")) else {
            throw AuthenticationError.invalidCredentials
        }
        return identity
    }
}
