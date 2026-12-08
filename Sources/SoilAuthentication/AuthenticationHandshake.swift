import Foundation
import Soil

/**
 Exchanges handshake messages with the remote side, before the connection is used for other messages.

 A handshake is created by the connection for each authentication, and passed to the ``AuthenticationMethod`` of each side.
 It's only valid until the method returns.

 Messages are received in the order of arrival, and the handshake fails if the connection is closed or the timeout is reached.
 Messages which arrive before the connection is closed can still be received, e.g. a rejection sent right before closing.
 */
public final class AuthenticationHandshake: Sendable {

    /**
     A secret value which is unique to the underlying encrypted connection, and identical on both sides.

     Methods should include it in their proofs, so that a proof is only valid on this connection,
     and can't be relayed by an attacker between two different encrypted connections.
     `nil`, if no channel binding was provided for the authentication.
     */
    public let channelBinding: Data?

    private let connection: any MessageConnection

    private let inbox: HandshakeInbox

    init(connection: any MessageConnection, inbox: HandshakeInbox, channelBinding: Data?) {
        self.connection = connection
        self.inbox = inbox
        self.channelBinding = channelBinding
    }

    /**
     Send a message to the remote side.
     - Parameter message: The message to send
     - Throws: An ``AuthenticationError`` if the handshake already ended, e.g. ``AuthenticationError/timedOut``
     */
    public func send(_ message: HandshakeMessage) async throws(AuthenticationError) {
        try inbox.checkCanSend()
        await connection.send(message: message.message).wait()
    }

    /**
     Wait for the next message from the remote side.
     - Returns: The received message
     - Throws: ``AuthenticationError/invalidMessage`` if the message is not a valid handshake message,
       or another ``AuthenticationError`` if the handshake ended before a message arrived.
     */
    public func receive() async throws(AuthenticationError) -> HandshakeMessage {
        try HandshakeMessage(decoding: await inbox.next())
    }

    /**
     Wait for the next message from the remote side, which must have a specific type.
     - Parameter type: The expected type of the message
     - Returns: The received message
     - Throws: ``AuthenticationError/rejected`` if the remote side rejected this side,
       ``AuthenticationError/invalidMessage`` if the message has a different type or is not a valid handshake message,
       or another ``AuthenticationError`` if the handshake ended before a message arrived.
     */
    public func receive(_ type: String) async throws(AuthenticationError) -> HandshakeMessage {
        let message = try await receive()
        guard message.type == type else {
            throw message.type == HandshakeMessage.rejected ? .rejected : .invalidMessage
        }
        return message
    }

    /**
     Get the data covered by a proof (e.g. a signature or authentication code), bound to the channel of this handshake.

     The data is the canonical encoding of a list with the label, the values and the ``channelBinding`` (if present),
     as specified in the implementation guide, so that proofs of custom methods can be verified by other implementations.
     - Parameter label: The purpose of the proof, which is unique to the method and step, so that it can't be used for other purposes
     - Parameter values: The values bound to the proof, e.g. the identities and nonces of both sides
     - Returns: The data to sign or authenticate
     */
    public func proofData(_ label: String, _ values: Value...) -> Data {
        SoilAuthentication.proofData(label, values, channelBinding: channelBinding)
    }
}
