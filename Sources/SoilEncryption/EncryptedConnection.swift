import Crypto
import Foundation
import Soil
import SoilSecurity

/**
 A frame connection which encrypts and authenticates all frames, with keys established by a handshake.

 Created by `encrypt(using:)` on a frame connection, and used like any other frame connection,
 e.g. to apply an encoding, or to authenticate it.

 Frames received after the handshake are held until a receiver is set for the first time,
 so that no frames are lost while the components using the connection are created.
 If a received frame can't be decrypted (e.g. because it was modified, dropped, replayed or reordered),
 the connection is closed, and a ``SoilSecurity/SecurityEvent/protocolViolation(reason:)`` is reported.
 If the held frames exceed the byte limit before the receiver is set, the connection is closed,
 and a ``SoilSecurity/SecurityEvent/limitExceeded(identity:limit:)`` is reported.
 Each of the events is only reported once.

 Closing the connection sends an encrypted close frame before the transport is closed,
 so that the remote side can distinguish a regular close from a connection that was cut off,
 e.g. by an attacker dropping the last frames. Check ``closeState`` in a handler of `onClose(perform:)`,
 which runs after all frames received before the close were processed.
 */
public final class EncryptedConnection: @unchecked Sendable {

    /**
     How an encrypted connection was closed.
     */
    public enum CloseState: Sendable, Equatable {

        /// The connection is open
        case open

        /// The connection was closed by this side with `close()`, or because a key reached the limit of its cipher
        case closedLocally

        /// The remote side sent its close frame, so all of its frames were received
        case closedByRemote

        /**
         The connection was closed without a close frame of the remote side, so its last frames may be missing.

         This happens if the transport fails, or an attacker cuts off the connection, which can't be distinguished.
         It's also the state after this side closed the connection due to an invalid frame, or too many held frames.
         */
        case truncated
    }

    /// The default maximum duration of a handshake
    public static let defaultTimeout: Duration = .seconds(10)

    /// The default maximum number of bytes of frames held before the receiver is set (4 MiB)
    public static let defaultMaxHeldBytes = 4 * 1024 * 1024

    /**
     A secret value which is unique to the connection, and identical on both sides.

     It binds an authentication over the connection to this encryption,
     so that the authentication can't be relayed by an attacker between two different encrypted connections.
     The binding is used automatically by `authenticate(using:encoding:)` on this connection.
     */
    public var channelBinding: Data {
        session.channelBinding
    }

    private let connection: any FrameConnection

    private let session: SessionCipher

    /// Receives the encrypted frames of the connection
    private let inbox: FrameInbox

    /// Holds the decrypted frames until the receiver is set
    private let relay: HeldRelay<Data>

    /// The maximum number of bytes of frames held before the receiver is set
    private let maxHeldBytes: Int

    private let onEvent: SecurityEventHandler?

    private let lock = NSLock()

    private weak var receiver: (any FrameReceiver)?

    /// Indicate that an event closing the connection was reported
    private var isFailed = false

    /// How the connection was closed
    private var state: CloseState = .open

    /// Indicate that the transport is closed, and all frames before it were processed
    private var isClosed = false

    /// The handlers to run once the connection is closed
    private var closeHandlers: [@Sendable () -> Void] = []

    private init(connection: any FrameConnection, session: SessionCipher, inbox: FrameInbox, maxHeldBytes: Int, onEvent: SecurityEventHandler?) {
        self.connection = connection
        self.session = session
        self.inbox = inbox
        self.maxHeldBytes = maxHeldBytes
        self.relay = HeldRelay(limit: maxHeldBytes, size: \.count)
        self.onEvent = onEvent
        inbox.relay.release { [weak self] frame in
            self?.process(frame) ?? CompletedRequest()
        }
    }

    /**
     How the connection was closed.

     The state is final once the handlers of `onClose(perform:)` run.
     */
    public var closeState: CloseState {
        lock.withLock { state }
    }

    private var currentReceiver: (any FrameReceiver)? {
        lock.withLock { receiver }
    }

    /**
     Process a received frame in order.
     - Parameter frame: The encrypted frame, or `nil` if the transport was closed
     */
    private func process(_ frame: Data?) -> any Request {
        guard let frame else {
            transportClosed()
            return CompletedRequest()
        }
        switch session.open(frame) {
        case .frame(let decrypted):
            return relay.push(decrypted) ?? fail(.limitExceeded(identity: nil, limit: "\(maxHeldBytes) bytes of frames held before the receiver is set"))
        case .close:
            lock.withLock {
                if state == .open {
                    state = .closedByRemote
                }
            }
            return connection.close()
        case nil:
            let isClosedByRemote = closeState == .closedByRemote
            return fail(.protocolViolation(reason: isClosedByRemote ? "Received a frame after the close frame" : "Received a frame which could not be decrypted"))
        }
    }

    /// Finish the close state after all frames are processed, and run the close handlers
    private func transportClosed() {
        let handlers = lock.withLock {
            if state == .open {
                state = .truncated
            }
            isClosed = true
            defer { closeHandlers = [] }
            return closeHandlers
        }
        handlers.forEach { $0() }
    }

    /// Report an event, only for the first failure
    private func reportFirst(_ event: SecurityEvent) {
        let isFirst = lock.withLock {
            defer { isFailed = true }
            return !isFailed
        }
        if isFirst {
            onEvent?(event)
        }
    }

    /// Report an event, and close the connection without a close frame, since frames of the remote side are lost
    private func fail(_ event: SecurityEvent) -> any Request {
        lock.withLock {
            if state == .open {
                state = .truncated
            }
        }
        reportFirst(event)
        return connection.close()
    }
}

extension EncryptedConnection: ChannelBound { }

extension EncryptedConnection: FrameConnection {

    @discardableResult
    public func send(message: Data) -> any Request {
        guard closeState == .open else {
            // Frames are dropped after the close, as by a closed transport
            return CompletedRequest()
        }
        guard let request = session.send(message, through: connection) else {
            // The usage limit of the keys is reached, which is a regular close
            reportFirst(.limitExceeded(identity: nil, limit: "Usage limit of the encryption keys"))
            return close()
        }
        return request
    }

    @discardableResult
    public func setReceiver(_ receiver: (any FrameReceiver)?) -> any Request {
        lock.withLock { self.receiver = receiver }
        guard receiver != nil else {
            return CompletedRequest()
        }
        return relay.release { [weak self] frame in
            self?.currentReceiver?.accept(frame: frame) ?? CompletedRequest()
        }
    }

    public func getReceiver() async -> (any FrameReceiver)? {
        currentReceiver
    }

    public func isOpen() async -> Bool {
        await connection.isOpen()
    }

    /**
     Close the connection.

     If the connection is open, the close frame is sent first, and the transport is closed once it's transmitted.
     - Returns: A request to wait until the transport is closed
     */
    @discardableResult
    public func close() -> any Request {
        let isOpen = lock.withLock {
            defer {
                if state == .open {
                    state = .closedLocally
                }
            }
            return state == .open
        }
        let connection = self.connection
        guard isOpen, let request = session.sendClose(through: connection) else {
            return connection.close()
        }
        return AsyncRequest {
            await request.wait()
            await connection.close().wait()
        }
    }

    /**
     Run a block once the connection is closed.

     The block runs after all frames received before the close were processed,
     so that ``closeState`` is final.
     */
    public func onClose(perform block: @escaping @Sendable () -> Void) async {
        let runNow = lock.withLock {
            if isClosed {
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

// MARK: Handshake

extension EncryptedConnection {

    /**
     Perform a handshake on a connection.

     The method is performed first, and then the keys are derived from its secret and all handshake frames.
     Both sides then confirm the keys to each other: Each side sends an empty encrypted frame,
     and checks that the frame of the remote side can be decrypted.
     The connection is closed if the handshake fails.
     */
    static func encrypt(
        _ connection: any FrameConnection,
        using method: some EncryptionMethod,
        cipher: some FrameCipher,
        timeout: Duration,
        maxHeldBytes: Int,
        onEvent: SecurityEventHandler?
    ) async throws -> EncryptedConnection {
        let inbox = FrameInbox(limit: maxHeldBytes)
        await connection.setReceiver(inbox).wait()
        await connection.onClose { [weak inbox] in
            inbox?.connectionClosed()
        }
        let timer = Task { [weak inbox] in
            try await Task.sleep(for: timeout)
            inbox?.fail(.timedOut)
        }
        defer { timer.cancel() }

        let handshake = EncryptionHandshake(connection: connection, inbox: inbox)
        do {
            let secret = try await method.exchangeKeys(handshake)
            let transcript = handshake.transcript
            let session = try SessionCipher(secret: secret, sent: transcript.sent, received: transcript.received, cipher: cipher)

            try inbox.checkCanSend()
            guard let request = session.send(Data(), through: connection) else {
                throw EncryptionError.keyMismatch
            }
            await request.wait()
            guard session.open(try await inbox.next()) == .frame(Data()) else {
                throw EncryptionError.keyMismatch
            }
            inbox.complete()
            return EncryptedConnection(connection: connection, session: session, inbox: inbox, maxHeldBytes: maxHeldBytes, onEvent: onEvent)
        } catch {
            onEvent?(.encryptionFailed(reason: error))
            inbox.fail(.connectionClosed)
            await connection.close().wait()
            throw error
        }
    }
}
