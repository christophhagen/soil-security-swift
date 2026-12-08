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
 */
public final class EncryptedConnection: @unchecked Sendable {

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

    /// Indicate that the connection was closed due to an invalid frame or too many held frames
    private var isFailed = false

    private init(connection: any FrameConnection, session: SessionCipher, inbox: FrameInbox, maxHeldBytes: Int, onEvent: SecurityEventHandler?) {
        self.connection = connection
        self.session = session
        self.inbox = inbox
        self.maxHeldBytes = maxHeldBytes
        self.relay = HeldRelay(limit: maxHeldBytes, size: \.count)
        self.onEvent = onEvent
        inbox.relay.release { [weak self] frame in
            self?.decrypt(frame) ?? CompletedRequest()
        }
    }

    private var currentReceiver: (any FrameReceiver)? {
        lock.withLock { receiver }
    }

    /// Decrypt a received frame, or close the connection if it's invalid
    private func decrypt(_ frame: Data) -> any Request {
        guard let decrypted = session.open(frame) else {
            return fail(.protocolViolation(reason: "Received a frame which could not be decrypted"))
        }
        return relay.push(decrypted) ?? fail(.limitExceeded(identity: nil, limit: "\(maxHeldBytes) bytes of frames held before the receiver is set"))
    }

    /// Report an event and close the connection, only for the first failure
    private func fail(_ event: SecurityEvent) -> any Request {
        let isFirst = lock.withLock {
            defer { isFailed = true }
            return !isFailed
        }
        guard isFirst else {
            return CompletedRequest()
        }
        onEvent?(event)
        return connection.close()
    }
}

extension EncryptedConnection: ChannelBound { }

extension EncryptedConnection: FrameConnection {

    @discardableResult
    public func send(message: Data) -> any Request {
        guard let request = session.send(message, through: connection) else {
            // The usage limit of the keys is reached
            return fail(.limitExceeded(identity: nil, limit: "Usage limit of the encryption keys"))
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

    @discardableResult
    public func close() -> any Request {
        connection.close()
    }

    public func onClose(perform block: @escaping @Sendable () -> Void) async {
        await connection.onClose(perform: block)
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
            inbox?.fail(.connectionClosed)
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
            guard session.open(try await inbox.next())?.isEmpty == true else {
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
