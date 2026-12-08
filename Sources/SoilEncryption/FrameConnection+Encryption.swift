import Soil
import SoilSecurity

extension FrameConnection {

    /**
     Encrypt the connection, with keys established by a handshake.

     Start the handshake right after the connection is established, since frames received earlier may be lost.
     The returned connection is a frame connection, so it can be combined with any encoding, e.g. with `apply(encoding:)`,
     or authenticated with `authenticate(using:encoding:)`.
     - Parameter method: The encryption method, which must match the method of the remote side
     - Parameter cipher: The cipher for the frames, which must match the cipher of the remote side
     - Parameter timeout: The maximum duration of the handshake
     - Parameter maxHeldBytes: The maximum number of bytes of frames queued during the handshake,
       or held afterwards until the receiver is set. More frames fail the handshake, or close the connection.
       Should be larger than the largest expected frame.
     - Parameter onEvent: A handler for the security events of the encryption
     - Returns: The encrypted connection, which must be used instead of this connection
     - Throws: An ``EncryptionError``, or an error thrown by the method. The connection is closed if the handshake fails.
     */
    public func encrypt(
        using method: some EncryptionMethod,
        cipher: some FrameCipher = .chaChaPoly,
        timeout: Duration = EncryptedConnection.defaultTimeout,
        maxHeldBytes: Int = EncryptedConnection.defaultMaxHeldBytes,
        onEvent: SecurityEventHandler? = nil
    ) async throws -> EncryptedConnection {
        try await EncryptedConnection.encrypt(self, using: method, cipher: cipher, timeout: timeout, maxHeldBytes: maxHeldBytes, onEvent: onEvent)
    }
}
