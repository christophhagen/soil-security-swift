import Crypto
import Foundation
import Testing
import Soil
import SoilAuthentication
@testable import SoilEncryption
import SoilSecurity
import SoilTestSupport

// MARK: Helpers

private let ciphers: [any FrameCipher] = [
    ChaChaPolyCipher(),
    AESGCMCipher(),
]

/// Collects security events
private final class EventCollector: @unchecked Sendable {

    private let lock = NSLock()

    private var collected: [SecurityEvent] = []

    var events: [SecurityEvent] {
        lock.withLock { collected }
    }

    var handler: SecurityEventHandler {
        { event in self.lock.withLock { self.collected.append(event) } }
    }
}

/// The result of a handshake between a server and a client
private struct HandshakeResult {
    let server: Result<EncryptedConnection, any Error>
    let client: Result<EncryptedConnection, any Error>
    let serverConnection: MemoryConnection
    let clientConnection: MemoryConnection

    var serverError: EncryptionError? {
        error(of: server)
    }

    var clientError: EncryptionError? {
        error(of: client)
    }

    private func error(of result: Result<EncryptedConnection, any Error>) -> EncryptionError? {
        guard case .failure(let error) = result else {
            return nil
        }
        return error as? EncryptionError
    }
}

/**
 Perform a handshake over a new in-memory connection.
 - Parameter intercept: Wraps the client end, e.g. to record or modify the frames sent by the client
 */
private func handshake(
    client: some EncryptionMethod,
    server: some EncryptionMethod,
    clientCipher: any FrameCipher = ChaChaPolyCipher(),
    serverCipher: any FrameCipher = ChaChaPolyCipher(),
    serverTimeout: Duration = .seconds(5),
    serverMaxHeldBytes: Int = EncryptedConnection.defaultMaxHeldBytes,
    onEvent: SecurityEventHandler? = nil,
    intercept: (any FrameConnection) -> any FrameConnection = { $0 }
) async -> HandshakeResult {
    let (serverConnection, clientConnection) = MemoryConnection.pair()
    let (serverResult, clientResult) = await connect(
        server: serverConnection,
        client: intercept(clientConnection),
        serverSide: { try await $0.encrypt(using: server, cipher: serverCipher, timeout: serverTimeout, maxHeldBytes: serverMaxHeldBytes, onEvent: onEvent) },
        clientSide: { try await $0.encrypt(using: client, cipher: clientCipher, timeout: .seconds(5)) })
    return .init(server: serverResult, client: clientResult, serverConnection: serverConnection, clientConnection: clientConnection)
}

/// Check that messages are exchanged in both directions over the encrypted connections
private func expectConnected(_ result: HandshakeResult, encoding: any MessageEncoding = BinaryMessageEncoding()) async throws {
    let server = try await result.server.get().apply(encoding: encoding)
    let client = try await result.client.get().apply(encoding: encoding)
    let serverReceived = MessageCollector()
    let clientReceived = MessageCollector()
    await server.setReceiver(serverReceived).wait()
    await client.setReceiver(clientReceived).wait()

    await client.send(message: .value(1, for: ["a"])).wait()
    await client.send(message: .value(2, for: ["b"])).wait()
    await server.send(message: .value(3, for: ["c"])).wait()
    await serverReceived.waitFor(count: 2)
    await clientReceived.waitFor(count: 1)
    #expect(await serverReceived.messages.map(\.path) == [["a"], ["b"]])
    #expect(await clientReceived.messages.map(\.path) == [["c"]])
}

private let testKey = Data((0..<32).map { UInt8($0) })

// MARK: Methods

@Suite("Encryption methods")
struct MethodTests {

    @Test("A key exchange encrypts the connection with any cipher", arguments: ciphers)
    func keyExchange(cipher: any FrameCipher) async throws {
        let result = await handshake(client: KeyExchangeEncryption(), server: KeyExchangeEncryption(), clientCipher: cipher, serverCipher: cipher)
        try await expectConnected(result)
    }

    @Test("A shared key encrypts the connection with any cipher", arguments: ciphers)
    func sharedKey(cipher: any FrameCipher) async throws {
        let result = await handshake(
            client: SharedKeyEncryption(key: testKey),
            server: SharedKeyEncryption(key: SymmetricKey(data: testKey)),
            clientCipher: cipher,
            serverCipher: cipher)
        try await expectConnected(result)
    }

    @Test("A different shared key is detected by both sides, and the connection is closed")
    func wrongSharedKey() async {
        let events = EventCollector()
        let result = await handshake(
            client: SharedKeyEncryption(key: Data(repeating: 1, count: 32)),
            server: SharedKeyEncryption(key: testKey),
            onEvent: events.handler)
        #expect(result.serverError == .keyMismatch)
        #expect(result.clientError == .keyMismatch)
        #expect(await !result.serverConnection.isOpen())
        #expect(await !result.clientConnection.isOpen())
        guard case .encryptionFailed(let reason) = events.events.first else {
            Issue.record("Missing event")
            return
        }
        #expect(reason as? EncryptionError == .keyMismatch)
    }

    @Test("A client verifies the signature of a server")
    func serverSignature() async throws {
        let serverKey = Curve25519.Signing.PrivateKey()
        let result = await handshake(
            client: SignatureEncryption(remoteKey: serverKey.publicKey),
            server: SignatureEncryption(key: serverKey))
        try await expectConnected(result)
    }

    @Test("Both sides verify their signatures, with any key type")
    func mutualSignature() async throws {
        let serverKey = P256.Signing.PrivateKey()
        let clientKey = Curve25519.Signing.PrivateKey()
        let result = await handshake(
            client: SignatureEncryption(key: clientKey, remoteKey: serverKey.publicKey),
            server: SignatureEncryption(key: serverKey, remoteKey: clientKey.publicKey))
        try await expectConnected(result)
    }

    @Test("A signature with a different key is rejected")
    func wrongSignature() async {
        let result = await handshake(
            client: SignatureEncryption(remoteKey: Curve25519.Signing.PrivateKey().publicKey),
            server: SignatureEncryption(key: Curve25519.Signing.PrivateKey()))
        #expect(result.clientError == .invalidCredentials)
        #expect(result.serverError == .connectionClosed)
    }

    @Test("A missing signature is rejected without waiting")
    func missingSignature() async {
        let result = await handshake(
            client: SignatureEncryption(remoteKey: Curve25519.Signing.PrivateKey().publicKey),
            server: SignatureEncryption(remoteKey: Curve25519.Signing.PrivateKey().publicKey))
        #expect(result.clientError == .invalidCredentials)
        #expect(result.serverError == .invalidCredentials)
    }

    @Test("A signature is read, also if it isn't verified")
    func unverifiedSignature() async throws {
        let result = await handshake(
            client: SignatureEncryption(key: Curve25519.Signing.PrivateKey()),
            server: SignatureEncryption(key: Curve25519.Signing.PrivateKey()))
        try await expectConnected(result)
    }

    @Test("Different methods fail")
    func differentMethods() async {
        let result = await handshake(
            client: KeyExchangeEncryption(),
            server: SignatureEncryption(key: Curve25519.Signing.PrivateKey()))
        #expect(result.serverError == .invalidFrame)
        #expect(result.clientError != nil)
    }

    @Test("Different ciphers fail")
    func differentCiphers() async {
        let result = await handshake(
            client: KeyExchangeEncryption(),
            server: KeyExchangeEncryption(),
            clientCipher: AESGCMCipher(),
            serverCipher: ChaChaPolyCipher())
        #expect(result.serverError == .keyMismatch)
        #expect(result.clientError == .keyMismatch)
    }

    @Test("A handshake without response times out")
    func timeout() async {
        let (connection, _) = MemoryConnection.pair()
        await #expect(throws: EncryptionError.timedOut) {
            try await connection.encrypt(using: KeyExchangeEncryption(), timeout: .milliseconds(50))
        }
        #expect(await !connection.isOpen())
    }

    @Test("Reflected handshake frames are rejected")
    func reflection() async {
        await #expect(throws: EncryptionError.invalidFrame) {
            try await EchoConnection().encrypt(using: SharedKeyEncryption(key: testKey))
        }
    }

    @Test("Frames queued during the handshake are limited by their size")
    func floodedHandshake() async {
        let result = await handshake(client: FloodingEncryption(), server: SlowEncryption(), serverMaxHeldBytes: 1000)
        #expect(result.serverError == .invalidFrame)
        #expect(await !result.serverConnection.isOpen())
    }
}

/// A method which sends 20 frames of 100 bytes, and then waits for a frame
private struct FloodingEncryption: EncryptionMethod {

    func exchangeKeys(_ handshake: EncryptionHandshake) async throws -> SymmetricKey {
        for _ in 0..<20 {
            try await handshake.send(Data(count: 100))
        }
        _ = try await handshake.receive()
        return SymmetricKey(size: .bits256)
    }
}

/// A method which reads the frames of a `FloodingEncryption`, after they arrived
private struct SlowEncryption: EncryptionMethod {

    func exchangeKeys(_ handshake: EncryptionHandshake) async throws -> SymmetricKey {
        try await Task.sleep(for: .milliseconds(200))
        for _ in 0..<20 {
            _ = try await handshake.receive()
        }
        try await handshake.send(Data([1]))
        return SymmetricKey(size: .bits256)
    }
}

/// A cipher which only allows 10 bytes per key
private struct LimitedCipher: FrameCipher {

    var byteLimit: UInt64 { 10 }

    func seal(_ frame: Data, key: SymmetricKey, nonce: Data) throws -> Data {
        try ChaChaPolyCipher().seal(frame, key: key, nonce: nonce)
    }

    func open(_ frame: Data, key: SymmetricKey, nonce: Data) throws -> Data {
        try ChaChaPolyCipher().open(frame, key: key, nonce: nonce)
    }
}

// MARK: Connection

@Suite("Encrypted connection")
struct ConnectionTests {

    @Test("Frames are encrypted, and differ for equal content")
    func encrypted() async throws {
        let recorder = Locked<InterceptingConnection?>(nil)
        let result = await handshake(client: KeyExchangeEncryption(), server: KeyExchangeEncryption(), intercept: { connection in
            let intercepting = InterceptingConnection(wrapping: connection)
            recorder.value = intercepting
            return intercepting
        })
        let client = try result.client.get()
        let plain = Data("A secret message".utf8)
        await client.send(message: plain).wait()
        await client.send(message: plain).wait()

        // Public key, confirmation, two frames
        let frames = try #require(recorder.value).sentFrames
        #expect(frames.count == 4)
        #expect(frames[2].count == plain.count + 16)
        #expect(frames[2] != frames[3])
        #expect(frames[2].range(of: plain) == nil)
    }

    @Test("Frames sent before the receiver is set are held")
    func held() async throws {
        let result = await handshake(client: KeyExchangeEncryption(), server: KeyExchangeEncryption())
        let server = try result.server.get()
        let client = try result.client.get()
        for index in 0..<10 {
            await client.send(message: Data([UInt8(index)])).wait()
        }
        try await Task.sleep(for: .milliseconds(10))
        let received = FrameCollector()
        await server.setReceiver(received).wait()
        await received.waitFor(count: 10)
        #expect(await received.frames == (0..<10).map { Data([UInt8($0)]) })
    }

    @Test("The channel binding is equal on both sides, and unique for each connection")
    func channelBinding() async throws {
        let first = await handshake(client: KeyExchangeEncryption(), server: KeyExchangeEncryption())
        let second = await handshake(client: KeyExchangeEncryption(), server: KeyExchangeEncryption())
        let binding = try first.client.get().channelBinding
        #expect(binding.count == 32)
        #expect(try first.server.get().channelBinding == binding)
        #expect(try second.client.get().channelBinding != binding)
    }

    @Test("A modified frame closes the connection", arguments: [
        // Flip a bit of the frame after the confirmation
        { (index: Int, frame: Data) -> Data? in
            guard index == 2 else { return frame }
            var modified = frame
            modified[modified.startIndex] ^= 1
            return modified
        },
        // Drop the frame after the confirmation
        { (index: Int, frame: Data) -> Data? in index == 2 ? nil : frame },
    ] as [@Sendable (Int, Data) -> Data?])
    func modified(modify: @escaping @Sendable (Int, Data) -> Data?) async throws {
        let events = EventCollector()
        let result = await handshake(client: KeyExchangeEncryption(), server: KeyExchangeEncryption(), onEvent: events.handler, intercept: {
            InterceptingConnection(wrapping: $0, modify: modify)
        })
        let server = try result.server.get()
        let client = try result.client.get()
        let received = FrameCollector()
        await server.setReceiver(received).wait()
        for index in 1...4 {
            await client.send(message: Data([UInt8(index)])).wait()
        }

        await waitForClose(of: result.serverConnection)
        #expect(await received.frames.isEmpty)
        guard case .protocolViolation = events.events.first else {
            Issue.record("Missing event")
            return
        }
        // Only the first invalid frame is reported
        #expect(events.events.count == 1)
    }

    @Test("Frames held before the receiver is set beyond the byte limit close the connection")
    func tooManyHeldFrames() async throws {
        let events = EventCollector()
        let result = await handshake(client: KeyExchangeEncryption(), server: KeyExchangeEncryption(), serverMaxHeldBytes: 1000, onEvent: events.handler)
        let server = try result.server.get()
        let client = try result.client.get()
        // 10 frames fit into the limit, the 11th exceeds it
        for _ in 0..<11 {
            await client.send(message: Data(count: 100)).wait()
        }
        await waitForClose(of: result.serverConnection)
        guard case .limitExceeded = events.events.first else {
            Issue.record("Missing event")
            return
        }
        #expect(events.events.count == 1)
        withExtendedLifetime(server) { }
    }

    @Test("The connection is closed once the key reaches the byte limit of the cipher")
    func byteLimit() async throws {
        let events = EventCollector()
        let (serverConnection, clientConnection) = MemoryConnection.pair()
        let (serverResult, clientResult) = await connect(
            server: serverConnection,
            client: clientConnection,
            serverSide: { try await $0.encrypt(using: KeyExchangeEncryption(), cipher: LimitedCipher()) },
            clientSide: { try await $0.encrypt(using: KeyExchangeEncryption(), cipher: LimitedCipher(), onEvent: events.handler) })
        let server = try serverResult.get()
        let client = try clientResult.get()
        let received = FrameCollector()
        await server.setReceiver(received).wait()

        await client.send(message: Data(count: 6)).wait()
        await received.waitFor(count: 1)
        await client.send(message: Data(count: 6)).wait()
        await waitForClose(of: server)
        #expect(await received.frames.count == 1)
        guard case .limitExceeded = events.events.first else {
            Issue.record("Missing event")
            return
        }
        // Reaching the limit is a regular close, with a close frame
        #expect(client.closeState == .closedLocally)
        #expect(server.closeState == .closedByRemote)
    }

    @Test("An encrypted connection can be authenticated with any encoding")
    func authenticated() async throws {
        let serverKey = Curve25519.Signing.PrivateKey()
        let encoding = JsonMessageEncoding()
        let (serverConnection, clientConnection) = MemoryConnection.pair()
        let (server, client) = await connect(
            server: serverConnection,
            client: clientConnection,
            serverSide: {
                try await $0.encrypt(using: SignatureEncryption(key: serverKey))
                    .authenticate(using: TokenVerification(token: "secret", identity: "admin"), encoding: encoding)
            },
            clientSide: {
                try await $0.encrypt(using: SignatureEncryption(remoteKey: serverKey.publicKey))
                    .authenticate(using: TokenAuthentication(token: "secret"), encoding: encoding)
            })
        #expect(try server.get().remoteIdentity == "admin")

        let received = MessageCollector()
        try await server.get().setReceiver(received).wait()
        try await client.get().send(message: .value(1, for: ["a"])).wait()
        await received.waitFor(count: 1)
        #expect(await received.messages.map(\.path) == [["a"]])
    }
}

// MARK: Close

/// Perform a key exchange, where the frames sent by the client can be modified
private func connected(onEvent: SecurityEventHandler? = nil, modify: @escaping @Sendable (Int, Data) -> Data? = { $1 }) async throws -> (server: EncryptedConnection, client: EncryptedConnection, result: HandshakeResult) {
    let result = await handshake(client: KeyExchangeEncryption(), server: KeyExchangeEncryption(), onEvent: onEvent, intercept: {
        InterceptingConnection(wrapping: $0, modify: modify)
    })
    return try (result.server.get(), result.client.get(), result)
}

@Suite("Authenticated close")
struct CloseTests {

    @Test("A closed connection delivers all frames, and is closed by the remote side")
    func regularClose() async throws {
        let (server, client, _) = try await connected()
        let received = FrameCollector()
        await server.setReceiver(received).wait()
        for index in 0..<3 {
            client.send(message: Data([UInt8(index)]))
        }
        #expect(server.closeState == .open)
        await client.close().wait()
        #expect(client.closeState == .closedLocally)

        await waitForClose(of: server)
        #expect(server.closeState == .closedByRemote)
        #expect(await received.frames == [Data([0]), Data([1]), Data([2])])
        await waitForClose(of: client)
        #expect(client.closeState == .closedLocally)
    }

    @Test("Frames held before the receiver is set are delivered after a regular close")
    func heldFramesBeforeClose() async throws {
        let (server, client, _) = try await connected()
        client.send(message: Data([1]))
        client.close()
        await waitForClose(of: server)
        #expect(server.closeState == .closedByRemote)

        let received = FrameCollector()
        await server.setReceiver(received).wait()
        await received.waitFor(count: 1)
        #expect(await received.frames == [Data([1])])
    }

    @Test("Closing the transport without a close frame is detected as truncation")
    func truncated() async throws {
        let events = EventCollector()
        let (server, client, result) = try await connected(onEvent: events.handler)
        client.send(message: Data([1]))
        // An attacker closes the connection
        result.clientConnection.close()
        await waitForClose(of: server)
        #expect(server.closeState == .truncated)
        await waitForClose(of: client)
        #expect(client.closeState == .truncated)
        // Not reported, since it can't be distinguished from a failure of the transport
        #expect(events.events.isEmpty)
    }

    @Test("A dropped close frame is detected as truncation")
    func droppedCloseFrame() async throws {
        // Public key, confirmation, one frame, close frame
        let (server, client, _) = try await connected(modify: { index, frame in index == 3 ? nil : frame })
        client.send(message: Data([1]))
        client.close()
        await waitForClose(of: server)
        #expect(server.closeState == .truncated)
    }

    @Test("Dropped frames before the close frame are detected")
    func droppedLastFrame() async throws {
        let events = EventCollector()
        let (server, client, _) = try await connected(onEvent: events.handler, modify: { index, frame in index == 3 ? nil : frame })
        let received = FrameCollector()
        await server.setReceiver(received).wait()
        client.send(message: Data([1]))
        client.send(message: Data([2]))
        client.close()
        await waitForClose(of: server)
        #expect(server.closeState == .truncated)
        #expect(await received.frames == [Data([1])])
        guard case .protocolViolation = events.events.first else {
            Issue.record("Missing event")
            return
        }
    }

    @Test("Frames are not sent after the close")
    func noFramesAfterClose() async throws {
        let recorder = Locked<InterceptingConnection?>(nil)
        let result = await handshake(client: KeyExchangeEncryption(), server: KeyExchangeEncryption(), intercept: { connection in
            let intercepting = InterceptingConnection(wrapping: connection)
            recorder.value = intercepting
            return intercepting
        })
        let client = try result.client.get()
        await client.close().wait()
        await client.send(message: Data([1])).wait()
        await client.close().wait()
        // Public key, confirmation, close frame
        let frames = try #require(recorder.value).sentFrames
        #expect(frames.count == 3)
        #expect(frames[2].count == 16)
    }
}

// MARK: Channel binding

/// Wrap an encrypted connection, so that its channel binding is not used automatically
private func unbound(_ connection: EncryptedConnection, unless isBound: Bool) -> any FrameConnection {
    isBound ? connection : InterceptingConnection(wrapping: connection)
}

/**
 An attacker in the middle, which encrypts a connection with each side, and relays the decrypted frames between them.
 - Returns: The results of the authentication of the client and the server
 */
private func relayAuthentication(
    client: some AuthenticationMethod,
    server: some AuthenticationMethod,
    bindChannel: Bool
) async -> (client: Result<AuthenticatedConnection, any Error>, server: Result<AuthenticatedConnection, any Error>) {
    let (clientEnd, attackerClientEnd) = MemoryConnection.pair()
    let (serverEnd, attackerServerEnd) = MemoryConnection.pair()
    let encoding = BinaryMessageEncoding()

    async let clientResult = result {
        let encrypted = try await clientEnd.encrypt(using: KeyExchangeEncryption())
        return try await unbound(encrypted, unless: bindChannel).authenticate(using: client, encoding: encoding)
    }
    async let serverResult = result {
        let encrypted = try await serverEnd.encrypt(using: KeyExchangeEncryption())
        return try await unbound(encrypted, unless: bindChannel).authenticate(using: server, encoding: encoding)
    }
    async let attacker = result {
        async let toClient = attackerClientEnd.encrypt(using: KeyExchangeEncryption())
        async let toServer = attackerServerEnd.encrypt(using: KeyExchangeEncryption())
        let (a, b) = try await (toClient, toServer)
        let relays = (Relay(to: b), Relay(to: a))
        await a.setReceiver(relays.0).wait()
        await b.setReceiver(relays.1).wait()
        return relays
    }
    // Keep the relays alive until both sides finished
    let relays = await attacker
    let results = await (clientResult, serverResult)
    withExtendedLifetime(relays) { }
    return results
}

/// Forwards received frames to a connection
private final class Relay: FrameReceiver {

    private let connection: EncryptedConnection

    init(to connection: EncryptedConnection) {
        self.connection = connection
    }

    func accept(frame data: Data) -> any Request {
        connection.send(message: data)
    }
}

@Suite("Channel binding")
struct ChannelBindingTests {

    @Test("Without channel binding, an attacker in the middle can relay the authentication")
    func relayedWithoutBinding() async throws {
        let key = SecureRandom.bytes(32)
        let results = await relayAuthentication(
            client: SharedKeyAuthentication(identity: "sensor", key: key, remoteIdentity: "server"),
            server: SharedKeyAuthentication(identity: "server", key: key, remoteIdentity: "sensor"),
            bindChannel: false)
        #expect(try results.server.get().remoteIdentity == "sensor")
        #expect(try results.client.get().remoteIdentity == "server")
    }

    @Test("With the automatic channel binding, a relayed shared key authentication fails")
    func sharedKey() async {
        let key = SecureRandom.bytes(32)
        let results = await relayAuthentication(
            client: SharedKeyAuthentication(identity: "sensor", key: key, remoteIdentity: "server"),
            server: SharedKeyAuthentication(identity: "server", key: key, remoteIdentity: "sensor"),
            bindChannel: true)
        #expect(throws: AuthenticationError.invalidCredentials) { try results.server.get() }
        #expect(throws: AuthenticationError.invalidCredentials) { try results.client.get() }
    }

    @Test("With the automatic channel binding, a relayed signature authentication fails")
    func signature() async {
        let clientKey = Curve25519.Signing.PrivateKey()
        let results = await relayAuthentication(
            client: SignatureAuthentication(identity: "sensor", key: clientKey),
            server: SignatureAuthentication(remoteKeys: { $0 == "sensor" ? clientKey.publicKey : nil }),
            bindChannel: true)
        #expect(throws: AuthenticationError.invalidCredentials) { try results.server.get() }
        #expect(throws: AuthenticationError.rejected) { try results.client.get() }
    }
}

// MARK: Key derivation

@Suite("Key derivation")
struct KeyDerivationTests {

    @Test("Both sides derive matching keys for each direction")
    func directions() throws {
        let secret = SymmetricKey(size: .bits256)
        let a = [Data([1, 2, 3])]
        let b = [Data([4, 5, 6])]
        let first = try SessionCipher(secret: secret, sent: a, received: b, cipher: ChaChaPolyCipher())
        let second = try SessionCipher(secret: secret, sent: b, received: a, cipher: ChaChaPolyCipher())
        #expect(first.channelBinding == second.channelBinding)

        let sent = RecordingConnection()
        for index in 0..<3 {
            _ = first.send(Data([UInt8(index)]), through: sent)
        }
        #expect(sent.frames.map { second.open($0) } == [.frame(Data([0])), .frame(Data([1])), .frame(Data([2]))])
        // The frames can't be decrypted in the other direction
        #expect(first.open(sent.frames[0]) == nil)
    }

    @Test("Frames can only be decrypted in order")
    func order() throws {
        let secret = SymmetricKey(size: .bits256)
        let a = [Data([1])]
        let b = [Data([2])]
        let sender = try SessionCipher(secret: secret, sent: a, received: b, cipher: AESGCMCipher())
        let receiver = try SessionCipher(secret: secret, sent: b, received: a, cipher: AESGCMCipher())
        let sent = RecordingConnection()
        _ = sender.send(Data([0]), through: sent)
        _ = sender.send(Data([1]), through: sent)
        #expect(receiver.open(sent.frames[1]) == nil)
        // Fails permanently
        #expect(receiver.open(sent.frames[0]) == nil)
    }

    @Test("The close frame is decrypted with the close key, and ends the direction")
    func closeFrame() throws {
        let secret = SymmetricKey(size: .bits256)
        let a = [Data([1])]
        let b = [Data([2])]
        let sender = try SessionCipher(secret: secret, sent: a, received: b, cipher: ChaChaPolyCipher())
        let receiver = try SessionCipher(secret: secret, sent: b, received: a, cipher: ChaChaPolyCipher())
        let sent = RecordingConnection()
        _ = sender.send(Data(), through: sent)
        #expect(sender.sendClose(through: sent) != nil)
        // Nothing is sent after the close frame
        #expect(sender.sendClose(through: sent) == nil)
        #expect(sender.send(Data(), through: sent) == nil)
        #expect(sent.frames.count == 2)
        // An empty data frame and the close frame have the same size, but differ
        #expect(sent.frames[0].count == sent.frames[1].count)
        #expect(receiver.open(sent.frames[0]) == .frame(Data()))
        #expect(receiver.open(sent.frames[1]) == .close)
        // No frames are decrypted after the close frame
        #expect(receiver.open(sent.frames[1]) == nil)
    }

    @Test("A close frame with a skipped counter is rejected")
    func closeFrameOrder() throws {
        let secret = SymmetricKey(size: .bits256)
        let a = [Data([1])]
        let b = [Data([2])]
        let sender = try SessionCipher(secret: secret, sent: a, received: b, cipher: AESGCMCipher())
        let receiver = try SessionCipher(secret: secret, sent: b, received: a, cipher: AESGCMCipher())
        let sent = RecordingConnection()
        _ = sender.send(Data([0]), through: sent)
        _ = sender.sendClose(through: sent)
        #expect(receiver.open(sent.frames[1]) == nil)
    }

    @Test("Equal frames on both sides are rejected")
    func reflected() {
        #expect(throws: EncryptionError.invalidFrame) {
            try SessionCipher(secret: SymmetricKey(size: .bits256), sent: [Data([1])], received: [Data([1])], cipher: ChaChaPolyCipher())
        }
    }
}

// MARK: Test connections

/// A value protected by a lock
private final class Locked<Value: Sendable>: @unchecked Sendable {

    private let lock = NSLock()

    private var stored: Value

    init(_ value: Value) {
        self.stored = value
    }

    var value: Value {
        get { lock.withLock { stored } }
        set { lock.withLock { stored = newValue } }
    }
}

/// Collects received frames
private actor FrameCollector: FrameReceiver {

    private(set) var frames: [Data] = []

    private var waiters: [(count: Int, continuation: CheckedContinuation<Void, Never>)] = []

    nonisolated func accept(frame data: Data) -> any Request {
        AsyncRequest { await self.append(data) }
    }

    private func append(_ frame: Data) {
        frames.append(frame)
        waiters.removeAll { waiter in
            guard frames.count >= waiter.count else { return false }
            waiter.continuation.resume()
            return true
        }
    }

    func waitFor(count: Int) async {
        guard frames.count < count else { return }
        await withCheckedContinuation { waiters.append((count, $0)) }
    }
}

/// Records sent frames, without a remote side
private final class RecordingConnection: FrameConnection, @unchecked Sendable {

    private let lock = NSLock()

    private var sent: [Data] = []

    var frames: [Data] {
        lock.withLock { sent }
    }

    func send(message: Data) -> any Request {
        lock.withLock { sent.append(message) }
        return CompletedRequest()
    }

    func setReceiver(_ receiver: (any FrameReceiver)?) -> any Request { CompletedRequest() }

    func getReceiver() async -> (any FrameReceiver)? { nil }

    func isOpen() async -> Bool { true }

    func close() -> any Request { CompletedRequest() }

    func onClose(perform block: @escaping @Sendable () -> Void) async { }
}

/// Sends all frames back to the sender, like an attacker reflecting them
private final class EchoConnection: FrameConnection, @unchecked Sendable {

    private let lock = NSLock()

    private var receiver: (any FrameReceiver)?

    func send(message: Data) -> any Request {
        let receiver = lock.withLock { self.receiver }
        return AsyncRequest { await receiver?.accept(frame: message).wait() }
    }

    func setReceiver(_ receiver: (any FrameReceiver)?) -> any Request {
        lock.withLock { self.receiver = receiver }
        return CompletedRequest()
    }

    func getReceiver() async -> (any FrameReceiver)? {
        lock.withLock { receiver }
    }

    func isOpen() async -> Bool { true }

    func close() -> any Request { CompletedRequest() }

    func onClose(perform block: @escaping @Sendable () -> Void) async { }
}
