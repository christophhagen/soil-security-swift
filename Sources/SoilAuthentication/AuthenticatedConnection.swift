import Foundation
import Soil
import SoilSecurity

/**
 A message connection which was authenticated with a handshake.

 Created by `authenticate(using:)` on a connection, and used like any other message connection, e.g. to host a storage.

 Messages received after the handshake are held until a receiver is set for the first time,
 so that no messages are lost while the components using the connection are created.
 The size of the held messages is limited, by an estimate of their memory (strings, data, and a fixed overhead per node and sample).
 If the held messages exceed the limit, the connection is closed, and a ``SoilSecurity/SecurityEvent/limitExceeded(identity:limit:)`` is reported.
 If the queued messages exceed the limit during the handshake, it fails with ``AuthenticationError/invalidMessage``.
 */
public final class AuthenticatedConnection: @unchecked Sendable {

    /// The default maximum duration of a handshake
    public static let defaultTimeout: Duration = .seconds(10)

    /// The default maximum estimated size of the messages held before the receiver is set (4 MiB)
    public static let defaultMaxHeldBytes = 4 * 1024 * 1024

    /**
     The identity of the remote side, as determined by the authentication method.

     `nil`, if the method does not authenticate the remote side, e.g. a client presenting a token to a server.
     */
    public let remoteIdentity: Identity?

    private let connection: any MessageConnection

    private let inbox: HandshakeInbox

    private let lock = NSLock()

    private weak var receiver: (any MessageReceiver)?

    private init(connection: any MessageConnection, inbox: HandshakeInbox, remoteIdentity: Identity?) {
        self.connection = connection
        self.inbox = inbox
        self.remoteIdentity = remoteIdentity
    }

    private var currentReceiver: (any MessageReceiver)? {
        lock.withLock { receiver }
    }
}

extension AuthenticatedConnection: MessageConnection {

    @discardableResult
    public func send(message: Message) -> any Request {
        connection.send(message: message)
    }

    @discardableResult
    public func setReceiver(_ receiver: (any MessageReceiver)?) -> any Request {
        lock.withLock { self.receiver = receiver }
        guard receiver != nil else {
            return CompletedRequest()
        }
        return inbox.relay.release { [weak self] message in
            self?.currentReceiver?.accept(message: message) ?? CompletedRequest()
        }
    }

    public func getReceiver() async -> (any MessageReceiver)? {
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

extension AuthenticatedConnection {

    /**
     Perform a handshake on a connection.

     The method is performed first, and then both sides confirm the result to each other:
     Each side sends `type = "accepted"` and waits for the confirmation of the remote side,
     or sends `type = "rejected"` if the remote side failed to authenticate (or is rate limited).
     The connection is closed if the handshake fails.
     - Parameter channelBinding: The channel binding of an underlying encrypted connection, passed to the method
     - Parameter didStart: Called once the handshake receives messages
     */
    static func authenticate(
        _ connection: any MessageConnection,
        using method: some AuthenticationMethod,
        channelBinding: Data?,
        timeout: Duration,
        maxHeldBytes: Int,
        onEvent: SecurityEventHandler?,
        didStart: @Sendable () -> Void = { }
    ) async throws -> AuthenticatedConnection {
        let inbox = HandshakeInbox(limit: maxHeldBytes) {
            onEvent?(.limitExceeded(identity: nil, limit: "\(maxHeldBytes) bytes of messages held before the receiver is set"))
            return connection.close()
        }
        await connection.setReceiver(inbox).wait()
        didStart()
        await connection.onClose { [weak inbox] in
            inbox?.fail(.connectionClosed)
        }
        let timer = Task { [weak inbox] in
            try await Task.sleep(for: timeout)
            inbox?.fail(.timedOut)
        }
        defer { timer.cancel() }

        let handshake = AuthenticationHandshake(connection: connection, inbox: inbox, channelBinding: channelBinding)
        do {
            let identity = try await method.authenticate(handshake)
            try await handshake.send(HandshakeMessage(HandshakeMessage.accepted))
            _ = try await handshake.receive(HandshakeMessage.accepted)
            inbox.complete()
            if let identity {
                onEvent?(.authenticated(identity: identity.name))
            }
            return AuthenticatedConnection(connection: connection, inbox: inbox, remoteIdentity: identity)
        } catch {
            let reason = error as? AuthenticationError
            if reason?.isReportedToRemote == true {
                try? await handshake.send(HandshakeMessage(HandshakeMessage.rejected))
            }
            if reason == .rateLimited {
                onEvent?(.limitExceeded(identity: nil, limit: "authentication attempts"))
            } else {
                onEvent?(.authenticationFailed(reason: error))
            }
            inbox.fail(.connectionClosed)
            await connection.close().wait()
            throw error
        }
    }
}
