import Foundation
import Soil

/**
 Exchanges unencrypted handshake frames with the remote side, before the connection is encrypted.

 A handshake is created by the connection for each encryption, and passed to the ``EncryptionMethod`` of each side.
 It's only valid until the method returns.

 Frames are received in the order of arrival, and the handshake fails if the connection is closed or the timeout is reached.
 All frames are recorded, so that the keys are bound to the complete handshake.
 */
public final class EncryptionHandshake: @unchecked Sendable {

    private let connection: any FrameConnection

    private let inbox: FrameInbox

    private let lock = NSLock()

    private var sent: [Data] = []

    private var received: [Data] = []

    init(connection: any FrameConnection, inbox: FrameInbox) {
        self.connection = connection
        self.inbox = inbox
    }

    /**
     Send a frame to the remote side.
     - Parameter frame: The frame to send
     - Throws: An ``EncryptionError`` if the handshake already ended, e.g. ``EncryptionError/timedOut``
     */
    public func send(_ frame: Data) async throws(EncryptionError) {
        try inbox.checkCanSend()
        lock.withLock { sent.append(frame) }
        await connection.send(message: frame).wait()
    }

    /**
     Wait for the next frame from the remote side.
     - Returns: The received frame
     - Throws: An ``EncryptionError`` if the handshake ended before a frame arrived.
     */
    public func receive() async throws(EncryptionError) -> Data {
        let frame = try await inbox.next()
        lock.withLock { received.append(frame) }
        return frame
    }

    /**
     Wait for the next frame from the remote side, which must have a specific size.
     - Parameter count: The required number of bytes
     - Returns: The received frame
     - Throws: ``EncryptionError/invalidFrame`` if the frame has a different size,
       or another ``EncryptionError`` if the handshake ended before a frame arrived.
     */
    public func receive(count: Int) async throws(EncryptionError) -> Data {
        let frame = try await receive()
        guard frame.count == count else {
            throw .invalidFrame
        }
        return frame
    }

    /// The frames sent and received so far
    var transcript: (sent: [Data], received: [Data]) {
        lock.withLock { (sent, received) }
    }
}
