import Foundation
import Soil
import SoilSecurity

/**
 Wraps a frame connection, and holds received frames until released.

 A `DecodedConnection` drops messages which arrive before its receiver is set,
 so frames are held until the handshake receives the decoded messages.
 */
final class HeldFrameConnection: @unchecked Sendable {

    private let connection: any FrameConnection

    private let relay = HeldRelay<Data>()

    private let lock = NSLock()

    private weak var receiver: (any FrameReceiver)?

    /// Wrap a connection, and hold all frames received from now on
    init(wrapping connection: any FrameConnection) async {
        self.connection = connection
        await connection.setReceiver(self).wait()
    }

    /// Forward the held frames and all further frames to the receiver
    func release() {
        relay.release { [weak self] frame in
            self?.currentReceiver?.accept(frame: frame) ?? CompletedRequest()
        }
    }

    private var currentReceiver: (any FrameReceiver)? {
        lock.withLock { receiver }
    }
}

extension HeldFrameConnection: FrameReceiver {

    @discardableResult
    func accept(frame data: Data) -> any Request {
        // Not limited, since the relay is released as soon as the handshake starts
        relay.push(data) ?? CompletedRequest()
    }
}

extension HeldFrameConnection: FrameConnection {

    @discardableResult
    func send(message: Data) -> any Request {
        connection.send(message: message)
    }

    @discardableResult
    func setReceiver(_ receiver: (any FrameReceiver)?) -> any Request {
        lock.withLock { self.receiver = receiver }
        return CompletedRequest()
    }

    func getReceiver() async -> (any FrameReceiver)? {
        currentReceiver
    }

    func isOpen() async -> Bool {
        await connection.isOpen()
    }

    @discardableResult
    func close() -> any Request {
        connection.close()
    }

    func onClose(perform block: @escaping @Sendable () -> Void) async {
        await connection.onClose(perform: block)
    }
}
