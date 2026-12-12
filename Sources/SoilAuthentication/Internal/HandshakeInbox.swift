import Foundation
import Soil
import SoilSecurity

/**
 Receives all messages of a connection.

 During the handshake, messages are queued until the handshake reads them.
 Once the handshake is complete, the remaining and all further messages are passed to the `relay`,
 which holds them until the receiver of the authenticated connection is set.

 Messages are accepted synchronously, so that their order is preserved.
 The estimated size of the queued or held messages is limited (see `MessageSize`): More messages during the handshake fail it,
 and more messages after the handshake call the overflow handler (once), which closes the connection.
 */
final class HandshakeInbox: MessageReceiver, @unchecked Sendable {

    private typealias Waiter = CheckedContinuation<Result<Message, AuthenticationError>, Never>

    private let lock = NSLock()

    /// The received messages with their estimated sizes, which were not read by the handshake yet
    private var messages: [(message: Message, size: Int)] = []

    /// The total estimated size of the queued `messages`
    private var queuedSize = 0

    /// The maximum estimated size of the queued or held messages
    private let limit: Int

    /// The handshake waiting for the next message
    private var waiter: Waiter?

    /// The reason why the handshake ended
    private var failure: AuthenticationError?

    /// Indicate that messages are forwarded to the relay
    private var isComplete = false

    /// Indicate that too many messages were held after the handshake
    private var didOverflow = false

    /// Called when too many messages are held after the handshake
    private let onOverflow: @Sendable () -> any Request

    /// Holds the messages after the handshake
    let relay: HeldRelay<Message>

    /**
     Create an inbox.
     - Parameter limit: The maximum estimated size of the queued or held messages, in bytes
     - Parameter onOverflow: Called once, if too many messages are held after the handshake
     */
    init(limit: Int, onOverflow: @escaping @Sendable () -> any Request) {
        self.limit = limit
        self.onOverflow = onOverflow
        self.relay = HeldRelay(limit: limit, size: MessageSize.estimate)
    }

    func accept(message: Message) -> any Request {
        // Only estimated during the handshake, afterwards the relay estimates held messages
        // Properties are referenced via `self`, since the local constants shadow them
        let size = lock.withLock { self.isComplete } ? 0 : MessageSize.estimate(message)
        let (isComplete, waiter, isOverflow) = lock.withLock { () -> (Bool, Waiter?, Bool) in
            if self.isComplete {
                return (true, nil, false)
            }
            if let waiter = self.waiter {
                self.waiter = nil
                return (false, waiter, false)
            }
            // Messages received before closing can still be read, e.g. a rejection.
            guard failure == nil || failure == .connectionClosed else {
                return (false, nil, false)
            }
            guard size <= limit - queuedSize else {
                return (false, nil, true)
            }
            messages.append((message, size))
            queuedSize += size
            return (false, nil, false)
        }
        if isComplete {
            return relay.push(message) ?? overflow()
        }
        if isOverflow {
            fail(.invalidMessage)
        }
        waiter?.resume(returning: .success(message))
        return CompletedRequest()
    }

    /// Call the overflow handler, if not already called
    private func overflow() -> any Request {
        let isFirst = lock.withLock {
            defer { didOverflow = true }
            return !didOverflow
        }
        return isFirst ? onOverflow() : CompletedRequest()
    }

    /// Wait for the next message
    func next() async throws(AuthenticationError) -> Message {
        try await withCheckedContinuation { (continuation: Waiter) in
            let result = lock.withLock { () -> Result<Message, AuthenticationError>? in
                if !messages.isEmpty {
                    let (message, size) = messages.removeFirst()
                    queuedSize -= size
                    return .success(message)
                }
                if let failure {
                    return .failure(failure)
                }
                precondition(waiter == nil, "Only one handshake message can be awaited at a time")
                waiter = continuation
                return nil
            }
            if let result {
                continuation.resume(returning: result)
            }
        }.get()
    }

    /**
     Throw an error, if messages can't be sent anymore.

     Sending is still possible after the connection is closed (without effect),
     so that the next receive reports a rejection sent by the remote side before closing.
     */
    func checkCanSend() throws(AuthenticationError) {
        let failure = lock.withLock { () -> AuthenticationError? in
            self.isComplete ? .connectionClosed : self.failure
        }
        if let failure, isComplete || failure != .connectionClosed {
            throw failure
        }
    }

    /**
     End the handshake with an error.

     The first error is kept. Received messages are discarded, unless the connection is closed.
     */
    func fail(_ error: AuthenticationError) {
        let (waiter, failure) = lock.withLock { () -> (Waiter?, AuthenticationError) in
            guard !isComplete else {
                return (nil, error)
            }
            let failure = self.failure ?? error
            self.failure = failure
            if error != .connectionClosed {
                messages = []
                queuedSize = 0
            }
            defer { self.waiter = nil }
            return (self.waiter, failure)
        }
        waiter?.resume(returning: .failure(failure))
    }

    /// End the handshake successfully, and pass the remaining messages to the relay
    func complete() {
        lock.withLock {
            guard !isComplete else {
                return
            }
            isComplete = true
            failure = failure ?? .connectionClosed
            // Not released yet, so the messages are only held
            // The queued messages fit into the limit of the relay
            messages.forEach { _ = relay.push($0.message) }
            messages = []
            queuedSize = 0
        }
    }
}
