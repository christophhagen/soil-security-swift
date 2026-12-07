import Soil
import SoilSecurity

extension MessageConnection {

    /**
     Authenticate the connection with a handshake.

     Start the handshake right after the connection is established, since messages received earlier may be lost.
     For frame connections, prefer ``Soil/FrameConnection/authenticate(using:encoding:timeout:onEvent:logger:)``,
     which also holds frames received while the handshake is set up.
     - Parameter method: The authentication method, which must match the method of the remote side
     - Parameter timeout: The maximum duration of the handshake
     - Parameter onEvent: A handler for the security events of the authentication
     - Returns: The authenticated connection with the ``AuthenticatedConnection/remoteIdentity``,
       which must be used instead of this connection
     - Throws: An ``AuthenticationError``, or an error thrown by the method. The connection is closed if the handshake fails.
     */
    public func authenticate(
        using method: some AuthenticationMethod,
        timeout: Duration = AuthenticatedConnection.defaultTimeout,
        onEvent: SecurityEventHandler? = nil
    ) async throws -> AuthenticatedConnection {
        try await AuthenticatedConnection.authenticate(self, using: method, timeout: timeout, onEvent: onEvent)
    }
}

extension FrameConnection {

    /**
     Apply an encoding to the connection, and authenticate it with a handshake.

     Use this function instead of `apply(encoding:)` right after the connection is established.
     - Parameter method: The authentication method, which must match the method of the remote side
     - Parameter encoding: The encoding of the messages
     - Parameter timeout: The maximum duration of the handshake
     - Parameter onEvent: A handler for the security events of the authentication
     - Parameter logger: The logger for the encoding
     - Returns: The authenticated message connection with the ``AuthenticatedConnection/remoteIdentity``
     - Throws: An ``AuthenticationError``, or an error thrown by the method. The connection is closed if the handshake fails.
     */
    public func authenticate(
        using method: some AuthenticationMethod,
        encoding: any MessageEncoding,
        timeout: Duration = AuthenticatedConnection.defaultTimeout,
        onEvent: SecurityEventHandler? = nil,
        logger: Logger? = nil
    ) async throws -> AuthenticatedConnection {
        let held = await HeldFrameConnection(wrapping: self)
        let messages = await held.apply(encoding: encoding, logger: logger)
        return try await AuthenticatedConnection.authenticate(messages, using: method, timeout: timeout, onEvent: onEvent, didStart: held.release)
    }
}
