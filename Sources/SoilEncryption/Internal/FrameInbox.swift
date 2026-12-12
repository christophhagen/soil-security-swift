import Foundation
import Soil
import SoilSecurity

/**
 Receives all frames of a connection.

 During the handshake, frames are queued until the handshake reads them.
 Once the handshake is complete, the remaining and all further frames are passed to the `relay`,
 which holds them until the encrypted connection is ready to decrypt them.
 When the connection is closed, `nil` is passed to the relay after all frames,
 so that the encrypted connection processes all frames (e.g. the close frame) before handling the close.

 Frames are accepted synchronously, so that their order is preserved.
 The total size of the frames queued during the handshake is limited, more frames fail it.
 */
final class FrameInbox: FrameReceiver, @unchecked Sendable {

    private typealias Waiter = CheckedContinuation<Result<Data, EncryptionError>, Never>

    private let lock = NSLock()

    /// The received frames, which were not read by the handshake yet
    private var frames: [Data] = []

    /// The total size of the queued `frames`
    private var queuedSize = 0

    /// The maximum total size of the queued frames, in bytes
    private let limit: Int

    /// The handshake waiting for the next frame
    private var waiter: Waiter?

    /// The reason why the handshake ended
    private var failure: EncryptionError?

    /// Indicate that frames are forwarded to the relay
    private var isComplete = false

    /// Indicate that the connection was closed
    private var isClosed = false

    /// Holds the frames after the handshake, until the encrypted connection is created,
    /// followed by `nil` once the connection is closed.
    /// Not limited, since it only holds the frames queued during the handshake.
    let relay = HeldRelay<Data?>()

    /**
     Create an inbox.
     - Parameter limit: The maximum total size of the frames queued during the handshake, in bytes
     */
    init(limit: Int) {
        self.limit = limit
    }

    func accept(frame data: Data) -> any Request {
        // Properties are referenced via `self`, since the local constants shadow them
        let (isComplete, waiter, isOverflow) = lock.withLock { () -> (Bool, Waiter?, Bool) in
            if self.isComplete {
                return (true, nil, false)
            }
            if let waiter = self.waiter {
                self.waiter = nil
                return (false, waiter, false)
            }
            guard failure == nil else {
                return (false, nil, false)
            }
            guard data.count <= limit - queuedSize else {
                return (false, nil, true)
            }
            frames.append(data)
            queuedSize += data.count
            return (false, nil, false)
        }
        if isComplete {
            return relay.push(data) ?? CompletedRequest()
        }
        if isOverflow {
            fail(.invalidFrame)
        }
        waiter?.resume(returning: .success(data))
        return CompletedRequest()
    }

    /// Wait for the next frame
    func next() async throws(EncryptionError) -> Data {
        try await withCheckedContinuation { (continuation: Waiter) in
            let result = lock.withLock { () -> Result<Data, EncryptionError>? in
                // Frames received before the connection was closed are still read
                if !frames.isEmpty {
                    let frame = frames.removeFirst()
                    queuedSize -= frame.count
                    return .success(frame)
                }
                if let failure {
                    return .failure(failure)
                }
                precondition(waiter == nil, "Only one handshake frame can be awaited at a time")
                waiter = continuation
                return nil
            }
            if let result {
                continuation.resume(returning: result)
            }
        }.get()
    }

    /// Throw an error, if the handshake already ended
    func checkCanSend() throws(EncryptionError) {
        let failure = lock.withLock { () -> EncryptionError? in
            self.isComplete ? .connectionClosed : self.failure
        }
        if let failure {
            throw failure
        }
    }

    /// End the handshake with an error, the first error is kept
    func fail(_ error: EncryptionError) {
        let (waiter, failure) = lock.withLock { () -> (Waiter?, EncryptionError) in
            guard !isComplete else {
                return (nil, error)
            }
            let failure = self.failure ?? error
            self.failure = failure
            frames = []
            queuedSize = 0
            defer { self.waiter = nil }
            return (self.waiter, failure)
        }
        waiter?.resume(returning: .failure(failure))
    }

    /**
     Handle the close of the connection.

     During the handshake, the handshake fails once the queued frames are read.
     Afterwards, `nil` is passed to the relay, after all received frames.
     */
    func connectionClosed() {
        let (isComplete, waiter) = lock.withLock { () -> (Bool, Waiter?) in
            guard !isClosed else {
                return (false, nil)
            }
            isClosed = true
            guard !self.isComplete else {
                return (true, nil)
            }
            // The queued frames are kept, since they may complete the handshake
            failure = failure ?? .connectionClosed
            defer { self.waiter = nil }
            return (false, self.waiter)
        }
        if isComplete {
            _ = relay.push(nil)
        }
        waiter?.resume(returning: .failure(.connectionClosed))
    }

    /// End the handshake successfully, and pass the remaining frames to the relay
    func complete() {
        lock.withLock {
            guard !isComplete else {
                return
            }
            isComplete = true
            // Not released yet, so the frames are only held
            frames.forEach { _ = relay.push($0) }
            if isClosed {
                _ = relay.push(nil)
            }
            frames = []
            queuedSize = 0
        }
    }
}
