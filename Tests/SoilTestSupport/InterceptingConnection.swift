import Foundation
import Soil

/**
 Wraps a frame connection, records sent frames, and can modify them, to simulate an attacker on the network.
 */
public final class InterceptingConnection: FrameConnection, @unchecked Sendable {

    private let connection: any FrameConnection

    private let lock = NSLock()

    private var frames: [Data] = []

    /// Modify a sent frame with its index, or return `nil` to drop it
    private let modify: @Sendable (Int, Data) -> Data?

    /**
     Wrap a connection.
     - Parameter connection: The connection to intercept
     - Parameter modify: Modify a sent frame with its index, or return `nil` to drop it
     */
    public init(wrapping connection: any FrameConnection, modify: @escaping @Sendable (Int, Data) -> Data? = { $1 }) {
        self.connection = connection
        self.modify = modify
    }

    /// The frames sent so far, before modification
    public var sentFrames: [Data] {
        lock.withLock { frames }
    }

    @discardableResult
    public func send(message: Data) -> any Request {
        let index = lock.withLock {
            frames.append(message)
            return frames.count - 1
        }
        guard let frame = modify(index, message) else {
            return CompletedRequest()
        }
        return connection.send(message: frame)
    }

    @discardableResult
    public func setReceiver(_ receiver: (any FrameReceiver)?) -> any Request {
        connection.setReceiver(receiver)
    }

    public func getReceiver() async -> (any FrameReceiver)? {
        await connection.getReceiver()
    }

    public func isOpen() async -> Bool {
        await connection.isOpen()
    }

    @discardableResult
    public func close() -> any Request {
        connection.close()
    }

    public func onClose(perform block: @escaping @Sendable () -> Void) async {
        await connection.onClose(perform: block)
    }
}

/**
 Run the server and client side of a connection concurrently.
 - Returns: The results of both sides
 */
public func connect<Server: Sendable, Client: Sendable>(
    server: any FrameConnection,
    client: any FrameConnection,
    serverSide: @escaping @Sendable (any FrameConnection) async throws -> Server,
    clientSide: @escaping @Sendable (any FrameConnection) async throws -> Client
) async -> (server: Result<Server, any Error>, client: Result<Client, any Error>) {
    async let serverResult = result { try await serverSide(server) }
    async let clientResult = result { try await clientSide(client) }
    return await (serverResult, clientResult)
}

/// Wait until a connection is closed
public func waitForClose(of connection: any Connection) async {
    let closed = AsyncStream<Void>.makeStream()
    await connection.onClose { closed.continuation.yield() }
    var iterator = closed.stream.makeAsyncIterator()
    await iterator.next()
}
