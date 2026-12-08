import Crypto

/**
 A method to establish the keys of an encrypted connection, used by one side of the connection.

 The method exchanges handshake frames with the remote side, and returns a secret shared by both sides.
 It may authenticate the remote side (e.g. with signatures or a shared key), or only protect against passive eavesdroppers.

 The connection handles the remaining steps, so the method only implements the steps specific to it:
 The keys for both directions are derived from the secret and all handshake frames,
 and both sides confirm that they derived the same keys, before frames are encrypted.
 Both sides of a connection must use matching methods, since the methods are not negotiated.

 Each side must contribute fresh random data to the frames it sends (e.g. an ephemeral public key),
 so that the keys are unique for each connection.
 */
public protocol EncryptionMethod: Sendable {

    /**
     Perform this side of the handshake.
     - Parameter handshake: The handshake to exchange frames with the remote side
     - Returns: The secret shared with the remote side
     - Throws: ``EncryptionError/invalidCredentials`` if the remote side failed to authenticate,
       ``EncryptionError/invalidFrame`` for unexpected frames, or any other error to close the connection.
     */
    func exchangeKeys(_ handshake: EncryptionHandshake) async throws -> SymmetricKey
}
