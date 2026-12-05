import Foundation
import Soil

/**
 One end of an in-memory frame connection, for testing.

 Behaves like a reliable transport: Frames are delivered in order, one at a time,
 and are buffered until a receiver is set for the first time.
 Closing one end closes both, and close handlers run after all received frames are delivered.
 */
public final class MemoryConnection: FrameConnection, @unchecked Sendable {

    private let lock = NSLock()

    /// The other end of the connection
    private var peer: MemoryConnection?

    private weak var receiver: (any FrameReceiver)?

    /// Indicate if frames are forwarded to the receiver
    private var isDelivering = false

    private var isClosed = false

    /// Indicate if all frames are delivered after closing
    private var isFinished = false

    private var closeHandlers: [@Sendable () -> Void] = []

    private let frames: AsyncStream<Data>

    private let incoming: AsyncStream<Data>.Continuation

    private init() {
        (frames, incoming) = AsyncStream<Data>.makeStream()
    }

    /// Create both ends of a connection
    public static func pair() -> (MemoryConnection, MemoryConnection) {
        let first = MemoryConnection()
        let second = MemoryConnection()
        first.peer = second
        second.peer = first
        return (first, second)
    }

    /// Receive a frame from the other end
    private func deliver(_ frame: Data) {
        let isClosed = lock.withLock { self.isClosed }
        if !isClosed {
            incoming.yield(frame)
        }
    }

    /// Forward received frames to the receiver, if not already started
    private func startDelivery() {
        let isFirst = lock.withLock {
            defer { isDelivering = true }
            return !isDelivering
        }
        guard isFirst else {
            return
        }
        Task {
            for await frame in frames {
                await lock.withLock { receiver }?.accept(frame: frame).wait()
            }
            let handlers = lock.withLock {
                isFinished = true
                defer { closeHandlers = [] }
                return closeHandlers
            }
            handlers.forEach { $0() }
        }
    }

    /// Close this end of the connection
    private func closeLocally() {
        let wasClosed = lock.withLock {
            defer { isClosed = true }
            return isClosed
        }
        guard !wasClosed else {
            return
        }
        incoming.finish()
        startDelivery()
    }

    // MARK: FrameConnection

    @discardableResult
    public func send(message: Data) -> any Request {
        let peer = lock.withLock { isClosed ? nil : self.peer }
        peer?.deliver(message)
        return CompletedRequest()
    }

    @discardableResult
    public func setReceiver(_ receiver: (any FrameReceiver)?) -> any Request {
        lock.withLock { self.receiver = receiver }
        if receiver != nil {
            startDelivery()
        }
        return CompletedRequest()
    }

    public func getReceiver() async -> (any FrameReceiver)? {
        lock.withLock { receiver }
    }

    // MARK: Connection

    public func isOpen() async -> Bool {
        lock.withLock { !isClosed }
    }

    @discardableResult
    public func close() -> any Request {
        let peer = lock.withLock { self.peer }
        closeLocally()
        peer?.closeLocally()
        return CompletedRequest()
    }

    public func onClose(perform block: @escaping @Sendable () -> Void) async {
        let runNow = lock.withLock {
            if isFinished {
                return true
            }
            closeHandlers.append(block)
            return false
        }
        if runNow {
            block()
        }
    }
}
