/**
 A method to authenticate a connection, used by one side of the connection.

 The method exchanges messages with the remote side through the handshake.
 It may authenticate the remote side (e.g. a server verifying a client), prove the identity of this side
 (e.g. a client presenting a token), or both.

 Once the method returns, the connection confirms the result with the remote side (`type = "accepted"`),
 so the method only implements the steps specific to it.
 Both sides of a connection must use matching methods, e.g. ``TokenAuthentication`` and ``TokenVerification``,
 since the methods are not negotiated.
 */
public protocol AuthenticationMethod: Sendable {

    /**
     Perform this side of the handshake.
     - Parameter handshake: The handshake to exchange messages with the remote side
     - Returns: The identity of the remote side, or `nil` if the method does not authenticate the remote side
     - Throws: ``AuthenticationError/invalidCredentials`` if the remote side failed to authenticate, which is reported to it,
       or any other error to close the connection without a response.
     */
    func authenticate(_ handshake: AuthenticationHandshake) async throws -> Identity?
}
