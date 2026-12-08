import Foundation
import Soil
import SoilSecurity

extension MessageConnection {

    /**
     Authenticate the connection with a handshake.

     Start the handshake right after the connection is established, since messages received earlier may be lost.
     For frame connections, prefer ``Soil/FrameConnection/authenticate(using:channelBinding:encoding:timeout:maxHeldBytes:onEvent:logger:)``,
     which also holds frames received while the handshake is set up.
     - Parameter method: The authentication method, which must match the method of the remote side
     - Parameter channelBinding: The channel binding of an underlying encrypted connection, e.g. `EncryptedConnection.channelBinding`,
       which binds the proofs of the method to the encrypted connection. Both sides must provide it.
     - Parameter timeout: The maximum duration of the handshake
     - Parameter maxHeldBytes: The maximum estimated size of the messages queued during the handshake,
       or held afterwards until the receiver is set. More messages fail the handshake, or close the connection.
     - Parameter onEvent: A handler for the security events of the authentication
     - Returns: The authenticated connection with the ``AuthenticatedConnection/remoteIdentity``,
       which must be used instead of this connection
     - Throws: An ``AuthenticationError``, or an error thrown by the method. The connection is closed if the handshake fails.
     */
    public func authenticate(
        using method: some AuthenticationMethod,
        channelBinding: Data? = nil,
        timeout: Duration = AuthenticatedConnection.defaultTimeout,
        maxHeldBytes: Int = AuthenticatedConnection.defaultMaxHeldBytes,
        onEvent: SecurityEventHandler? = nil
    ) async throws -> AuthenticatedConnection {
        try await AuthenticatedConnection.authenticate(
            self, using: method, channelBinding: channelBinding, timeout: timeout, maxHeldBytes: maxHeldBytes, onEvent: onEvent)
    }
}

extension FrameConnection {

    /**
     Apply an encoding to the connection, and authenticate it with a handshake.

     Use this function instead of `apply(encoding:)` right after the connection is established.
     If this connection is an `EncryptedConnection`, its channel binding is used automatically,
     so that the proofs of the method are bound to the encrypted connection.
     - Parameter method: The authentication method, which must match the method of the remote side
     - Parameter channelBinding: The channel binding of an underlying encrypted connection, which binds the proofs of the method to it.
       Both sides must provide it. `nil` uses the channel binding of this connection, if it is encrypted.
     - Parameter encoding: The encoding of the messages
     - Parameter timeout: The maximum duration of the handshake
     - Parameter maxHeldBytes: The maximum estimated size of the messages queued during the handshake,
       or held afterwards until the receiver is set. More messages fail the handshake, or close the connection.
     - Parameter onEvent: A handler for the security events of the authentication
     - Parameter logger: The logger for the encoding
     - Returns: The authenticated message connection with the ``AuthenticatedConnection/remoteIdentity``
     - Throws: An ``AuthenticationError``, or an error thrown by the method. The connection is closed if the handshake fails.
     */
    public func authenticate(
        using method: some AuthenticationMethod,
        channelBinding: Data? = nil,
        encoding: any MessageEncoding,
        timeout: Duration = AuthenticatedConnection.defaultTimeout,
        maxHeldBytes: Int = AuthenticatedConnection.defaultMaxHeldBytes,
        onEvent: SecurityEventHandler? = nil,
        logger: Logger? = nil
    ) async throws -> AuthenticatedConnection {
        let channelBinding = channelBinding ?? (self as? any ChannelBound)?.channelBinding
        let held = await HeldFrameConnection(wrapping: self)
        let messages = await held.apply(encoding: encoding, logger: logger)
        return try await AuthenticatedConnection.authenticate(messages, using: method, channelBinding: channelBinding, timeout: timeout, maxHeldBytes: maxHeldBytes, onEvent: onEvent, didStart: held.release)
    }
}
