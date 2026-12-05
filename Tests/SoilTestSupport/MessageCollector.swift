import Foundation
import Soil

/// Collects received messages for inspection
public actor MessageCollector: MessageReceiver {

    public private(set) var messages: [Message] = []

    private var waiters: [(count: Int, continuation: CheckedContinuation<Void, Never>)] = []

    public init() { }

    public nonisolated func accept(message: Message) -> any Request {
        AsyncRequest { await self.append(message) }
    }

    private func append(_ message: Message) {
        messages.append(message)
        waiters.removeAll { waiter in
            guard messages.count >= waiter.count else { return false }
            waiter.continuation.resume()
            return true
        }
    }

    /// Wait until at least `count` messages are received
    public func waitFor(count: Int) async {
        guard messages.count < count else { return }
        await withCheckedContinuation { waiters.append((count, $0)) }
    }

    /// The single values at the root of the received data messages
    public var values: [Value?] {
        messages.map { $0.data.currentValue }
    }

    /// The fields of the received messages, in the form of handshake messages
    public var fields: [[String: Value]] {
        messages.map { $0.data.children.compactMapValues { $0.currentValue } }
    }
}

/// Capture the result of an async throwing operation
public func result<T>(_ operation: () async throws -> T) async -> Result<T, any Error> {
    do {
        return .success(try await operation())
    } catch {
        return .failure(error)
    }
}
