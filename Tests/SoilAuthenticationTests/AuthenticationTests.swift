import Crypto
import Foundation
import Testing
import Soil
@testable import SoilAuthentication
import SoilSecurity
import SoilTestSupport

// MARK: Helpers

private let encodings: [any MessageEncoding] = [
    JsonMessageEncoding(),
    CompactJsonMessageEncoding(),
    BinaryMessageEncoding(),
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
    let server: Result<AuthenticatedConnection, any Error>
    let client: Result<AuthenticatedConnection, any Error>
    let serverConnection: MemoryConnection
    let clientConnection: MemoryConnection

    var serverError: AuthenticationError? {
        error(of: server)
    }

    var clientError: AuthenticationError? {
        error(of: client)
    }

    private func error(of result: Result<AuthenticatedConnection, any Error>) -> AuthenticationError? {
        guard case .failure(let error) = result else {
            return nil
        }
        return error as? AuthenticationError
    }
}

/// Perform a handshake over a new in-memory connection
private func handshake(
    client: some AuthenticationMethod,
    server: some AuthenticationMethod,
    encoding: any MessageEncoding = BinaryMessageEncoding(),
    serverTimeout: Duration = .seconds(5),
    serverMaxHeldBytes: Int = AuthenticatedConnection.defaultMaxHeldBytes,
    onEvent: SecurityEventHandler? = nil,
    clientBinding: Data? = nil,
    serverBinding: Data? = nil
) async -> HandshakeResult {
    let (serverConnection, clientConnection) = MemoryConnection.pair()
    let (serverResult, clientResult) = await connect(
        server: serverConnection,
        client: clientConnection,
        serverSide: { try await $0.authenticate(using: server, channelBinding: serverBinding, encoding: encoding, timeout: serverTimeout, maxHeldBytes: serverMaxHeldBytes, onEvent: onEvent) },
        clientSide: { try await $0.authenticate(using: client, channelBinding: clientBinding, encoding: encoding, timeout: .seconds(5)) })
    return .init(server: serverResult, client: clientResult, serverConnection: serverConnection, clientConnection: clientConnection)
}

/// Sends all received frames back, like an attacker reflecting the messages of a side
private final class Reflector: FrameReceiver, @unchecked Sendable {

    private let connection: MemoryConnection

    init(_ connection: MemoryConnection) {
        self.connection = connection
    }

    func accept(frame data: Data) -> any Request {
        connection.send(message: data)
    }
}

/// Authenticate a side, whose messages are reflected back to it
private func reflectedHandshake(_ method: some AuthenticationMethod) async -> Result<AuthenticatedConnection, any Error> {
    let (side, attacker) = MemoryConnection.pair()
    let reflector = Reflector(attacker)
    await attacker.setReceiver(reflector).wait()
    let result = await result {
        try await side.authenticate(using: method, encoding: BinaryMessageEncoding(), timeout: .seconds(5))
    }
    withExtendedLifetime(reflector) { }
    return result
}

/// Check that messages are exchanged in both directions after the handshake
private func expectConnected(_ result: HandshakeResult) async throws {
    let server = try result.server.get()
    let client = try result.client.get()
    let serverReceived = MessageCollector()
    let clientReceived = MessageCollector()
    await server.setReceiver(serverReceived).wait()
    await client.setReceiver(clientReceived).wait()

    await client.send(message: .value(1, for: ["a"])).wait()
    await server.send(message: .value(2, for: ["b"])).wait()
    await serverReceived.waitFor(count: 1)
    await clientReceived.waitFor(count: 1)
    #expect(await serverReceived.messages.map(\.path) == [["a"]])
    #expect(await clientReceived.messages.map(\.path) == [["b"]])
}

// MARK: Token

@Suite("Token authentication")
struct TokenTests {

    @Test("A valid token is accepted with any encoding", arguments: encodings)
    func accepted(encoding: any MessageEncoding) async throws {
        let result = await handshake(
            client: TokenAuthentication(token: "secret"),
            server: TokenVerification(token: "secret", identity: "admin"),
            encoding: encoding)
        #expect(try result.server.get().remoteIdentity == "admin")
        #expect(try result.client.get().remoteIdentity == nil)
        try await expectConnected(result)
    }

    @Test("An invalid token is rejected, and the connection is closed")
    func rejected() async {
        let events = EventCollector()
        let result = await handshake(
            client: TokenAuthentication(token: "wrong"),
            server: TokenVerification(token: "secret", identity: "admin"),
            onEvent: events.handler)
        #expect(result.serverError == .invalidCredentials)
        #expect(result.clientError == .rejected)
        #expect(await !result.serverConnection.isOpen())
        #expect(await !result.clientConnection.isOpen())
        guard case .authenticationFailed(let reason) = events.events.first else {
            Issue.record("Missing event")
            return
        }
        #expect(reason as? AuthenticationError == .invalidCredentials)
    }

    @Test("Custom validation provides identities with scopes")
    func validation() async throws {
        let tokens: [String: Identity] = ["a": Identity("alice", scopes: ["config"]), "b": "bob"]
        let events = EventCollector()
        let result = await handshake(
            client: TokenAuthentication(token: "a"),
            server: TokenVerification { tokens[$0] },
            onEvent: events.handler)
        let identity = try #require(try result.server.get().remoteIdentity)
        #expect(identity.name == "alice")
        #expect(identity.scopes == ["config"])
        guard case .authenticated(let name) = events.events.first else {
            Issue.record("Missing event")
            return
        }
        #expect(name == "alice")
    }
}

// MARK: Shared key

@Suite("Shared key authentication")
struct SharedKeyTests {

    private let key = SecureRandom.bytes(32)

    @Test("Both sides are authenticated with any encoding", arguments: encodings)
    func mutual(encoding: any MessageEncoding) async throws {
        let result = await handshake(
            client: SharedKeyAuthentication(identity: "sensor", key: key, remoteIdentity: "server"),
            server: SharedKeyAuthentication(identity: "server", keys: { [key] in $0 == "sensor" ? key : nil }),
            encoding: encoding)
        #expect(try result.server.get().remoteIdentity == "sensor")
        #expect(try result.client.get().remoteIdentity == "server")
        try await expectConnected(result)
    }

    @Test("Wrong keys fail on both sides")
    func wrongKey() async {
        let result = await handshake(
            client: SharedKeyAuthentication(identity: "sensor", key: SecureRandom.bytes(32), remoteIdentity: "server"),
            server: SharedKeyAuthentication(identity: "server", key: key, remoteIdentity: "sensor"))
        #expect(result.serverError == .invalidCredentials)
        #expect(result.clientError == .invalidCredentials)
    }

    @Test("Unknown identities look like wrong keys")
    func unknownIdentity() async {
        let result = await handshake(
            client: SharedKeyAuthentication(identity: "other", key: key, remoteIdentity: "server"),
            server: SharedKeyAuthentication(identity: "server", key: key, remoteIdentity: "sensor"))
        #expect(result.serverError == .invalidCredentials)
        #expect(result.clientError == .invalidCredentials)
    }

    @Test("The client verifies the identity of the server")
    func serverIdentity() async {
        // The impostor knows the key, but has a different identity than expected.
        // The client uses a random key for the unknown identity, so the impostor can't verify the client either.
        let result = await handshake(
            client: SharedKeyAuthentication(identity: "sensor", key: key, remoteIdentity: "server"),
            server: SharedKeyAuthentication(identity: "impostor", key: key, remoteIdentity: "sensor"))
        #expect(result.clientError == .invalidCredentials)
        #expect(result.serverError == .invalidCredentials)
    }

    @Test("Proofs can't be reflected")
    func reflection() {
        let (a, b) = (Value.string("a"), Value.string("b"))
        let (nonceA, nonceB) = (Value.data(SecureRandom.bytes(32)), Value.data(SecureRandom.bytes(32)))
        #expect(proofData("label", a, b, nonceA, nonceB) != proofData("label", b, a, nonceB, nonceA))
        // Same identities on both sides
        #expect(proofData("label", a, a, nonceA, nonceB) != proofData("label", a, a, nonceB, nonceA))
    }

    @Test("Reflected messages are rejected, also if the key of the own identity is known")
    func reflectedMessages() async {
        let key = SecureRandom.bytes(32)
        let result = await reflectedHandshake(SharedKeyAuthentication(identity: "node", keys: { _ in key }))
        #expect(throws: AuthenticationError.invalidMessage) { try result.get() }
    }
}

// MARK: Signature

@Suite("Signature authentication")
struct SignatureTests {

    private let clientKey = Curve25519.Signing.PrivateKey()

    private let serverKey = Curve25519.Signing.PrivateKey()

    private var server: SignatureAuthentication {
        SignatureAuthentication(identity: "server", key: serverKey, remoteKeys: { [clientKey] in
            $0 == "sensor" ? clientKey.publicKey : nil
        })
    }

    private var client: SignatureAuthentication {
        SignatureAuthentication(identity: "sensor", key: clientKey, remoteKeys: { [serverKey] in
            $0 == "server" ? serverKey.publicKey : nil
        })
    }

    @Test("Both sides are authenticated with any encoding", arguments: encodings)
    func mutual(encoding: any MessageEncoding) async throws {
        let result = await handshake(client: client, server: server, encoding: encoding)
        #expect(try result.server.get().remoteIdentity == "sensor")
        #expect(try result.client.get().remoteIdentity == "server")
        try await expectConnected(result)
    }

    @Test("Only the client is authenticated")
    func clientOnly() async throws {
        let result = await handshake(
            client: SignatureAuthentication(identity: "sensor", key: clientKey),
            server: SignatureAuthentication(remoteKeys: { [clientKey] in $0 == "sensor" ? clientKey.publicKey : nil }))
        #expect(try result.server.get().remoteIdentity == "sensor")
        #expect(try result.client.get().remoteIdentity == nil)
    }

    @Test("Only the server is authenticated")
    func serverOnly() async throws {
        let result = await handshake(
            client: SignatureAuthentication(remoteKeys: { [serverKey] in $0 == "server" ? serverKey.publicKey : nil }),
            server: SignatureAuthentication(identity: "server", key: serverKey))
        #expect(try result.server.get().remoteIdentity == nil)
        #expect(try result.client.get().remoteIdentity == "server")
    }

    @Test("P256 keys are supported")
    func p256() async throws {
        let key = P256.Signing.PrivateKey()
        let result = await handshake(
            client: SignatureAuthentication(identity: "sensor", key: key),
            server: SignatureAuthentication(remoteKeys: { _ in key.publicKey }))
        #expect(try result.server.get().remoteIdentity == "sensor")
    }

    @Test("A wrong key of the client is rejected")
    func wrongClientKey() async {
        let result = await handshake(
            client: SignatureAuthentication(identity: "sensor", key: Curve25519.Signing.PrivateKey(), remoteKeys: { [serverKey] _ in serverKey.publicKey }),
            server: server)
        #expect(result.serverError == .invalidCredentials)
        #expect(result.clientError == .rejected)
    }

    @Test("A wrong key of the server is rejected")
    func wrongServerKey() async {
        let result = await handshake(
            client: client,
            server: SignatureAuthentication(identity: "server", key: Curve25519.Signing.PrivateKey(), remoteKeys: { [clientKey] _ in clientKey.publicKey }))
        #expect(result.clientError == .invalidCredentials)
        #expect(result.serverError == .rejected)
    }

    @Test("Reflected messages are rejected, also if the key of the own identity is known")
    func reflectedMessages() async {
        let key = Curve25519.Signing.PrivateKey()
        let result = await reflectedHandshake(SignatureAuthentication(identity: "node", key: key, remoteKeys: { _ in key.publicKey }))
        #expect(throws: AuthenticationError.invalidMessage) { try result.get() }
    }

    @Test("A signature of another identity is rejected")
    func otherIdentity() async {
        let other = Curve25519.Signing.PrivateKey()
        let result = await handshake(
            client: SignatureAuthentication(identity: "sensor", key: other),
            server: SignatureAuthentication(remoteKeys: { [clientKey] in ["sensor": clientKey.publicKey, "other": other.publicKey][$0] }))
        #expect(result.serverError == .invalidCredentials)
    }

    @Test("Unknown identities are rejected")
    func unknownIdentity() async {
        let result = await handshake(
            client: SignatureAuthentication(identity: "unknown", key: clientKey),
            server: server)
        #expect(result.serverError == .invalidCredentials)
        #expect(result.clientError == .rejected)
    }

    @Test("A side without a key is rejected, if a proof is required")
    func missingProof() async {
        let result = await handshake(
            client: SignatureAuthentication(remoteKeys: { [serverKey] _ in serverKey.publicKey }),
            server: server)
        #expect(result.serverError == .invalidCredentials)
        #expect(result.clientError == .rejected)
    }
}

// MARK: Rate limiting

// MARK: Channel binding

@Suite("Channel binding")
struct ChannelBindingTests {

    private static let binding = Data(repeating: 1, count: 32)

    private static let cases: [(client: Data?, server: Data?, accepted: Bool)] = [
        (binding, binding, true),
        (binding, Data(repeating: 2, count: 32), false),
        (binding, nil, false),
        (nil, binding, false),
    ]

    @Test("Shared key proofs are bound to the channel", arguments: cases)
    func sharedKey(client: Data?, server: Data?, accepted: Bool) async throws {
        let key = SecureRandom.bytes(32)
        let result = await handshake(
            client: SharedKeyAuthentication(identity: "sensor", key: key, remoteIdentity: "server"),
            server: SharedKeyAuthentication(identity: "server", key: key, remoteIdentity: "sensor"),
            clientBinding: client,
            serverBinding: server)
        if accepted {
            try await expectConnected(result)
        } else {
            #expect(result.serverError == .invalidCredentials)
            #expect(result.clientError == .invalidCredentials)
        }
    }

    @Test("Signatures are bound to the channel", arguments: cases)
    func signature(client: Data?, server: Data?, accepted: Bool) async throws {
        let clientKey = Curve25519.Signing.PrivateKey()
        let result = await handshake(
            client: SignatureAuthentication(identity: "sensor", key: clientKey),
            server: SignatureAuthentication(remoteKeys: { $0 == "sensor" ? clientKey.publicKey : nil }),
            clientBinding: client,
            serverBinding: server)
        if accepted {
            #expect(try result.server.get().remoteIdentity == "sensor")
        } else {
            #expect(result.serverError == .invalidCredentials)
            #expect(result.clientError == .rejected)
        }
    }
}

@Suite("Rate limiting")
struct RateLimitTests {

    private let clock = ManualClock()

    private let limiter: RateLimiter<String, ManualClock>

    init() {
        limiter = RateLimiter(capacity: 2, refillInterval: .seconds(60), clock: clock)
    }

    private func attempt(token: String, onEvent: SecurityEventHandler? = nil) async -> HandshakeResult {
        await handshake(
            client: TokenAuthentication(token: token),
            server: TokenVerification(token: "secret", identity: "admin").rateLimited(by: limiter, key: "address"),
            onEvent: onEvent)
    }

    @Test("Failed attempts are limited")
    func failedAttempts() async {
        #expect(await attempt(token: "wrong").serverError == .invalidCredentials)
        #expect(await attempt(token: "wrong").serverError == .invalidCredentials)

        let events = EventCollector()
        let limited = await attempt(token: "secret", onEvent: events.handler)
        #expect(limited.serverError == .rateLimited)
        #expect(limited.clientError == .rejected)
        guard case .limitExceeded = events.events.first else {
            Issue.record("Missing event")
            return
        }

        // A token is refilled after the interval
        clock.advance(by: .seconds(60))
        #expect(await attempt(token: "secret").serverError == nil)
    }

    @Test("Successful attempts are not limited")
    func successfulAttempts() async {
        for _ in 0..<5 {
            #expect(await attempt(token: "secret").serverError == nil)
        }
        #expect(limiter.tokens(for: "address") == 2)
    }
}

// MARK: Handshake

/// A method with a custom protocol, to check that new methods can be added
private struct EchoMethod: AuthenticationMethod {

    let isInitiator: Bool

    func authenticate(_ handshake: AuthenticationHandshake) async throws -> Identity? {
        if isInitiator {
            try await handshake.send(HandshakeMessage("ping", ["value": .integer(42)]))
            let pong = try await handshake.receive("pong")
            return pong["value"] == .integer(42) ? "responder" : nil
        }
        let ping = try await handshake.receive("ping")
        try await handshake.send(HandshakeMessage("pong", ["value": ping["value"] ?? .null]))
        return "initiator"
    }
}

/// A method which waits for a message that never arrives
private struct WaitingMethod: AuthenticationMethod {

    func authenticate(_ handshake: AuthenticationHandshake) async throws -> Identity? {
        _ = try await handshake.receive("never")
        return nil
    }
}

/// The number of messages sent by a `FloodingMethod`
private let floodCount = 100

/// A small limit of held bytes, which is exceeded by the messages of a `FloodingMethod`
private let smallLimit = 2000

/// A method which sends many messages, and then waits for the result
private struct FloodingMethod: AuthenticationMethod {

    func authenticate(_ handshake: AuthenticationHandshake) async throws -> Identity? {
        for _ in 0..<floodCount {
            try await handshake.send(HandshakeMessage("flood"))
        }
        return nil
    }
}

/// A method which reads the messages of a `FloodingMethod`, after they arrived
private struct SlowMethod: AuthenticationMethod {

    func authenticate(_ handshake: AuthenticationHandshake) async throws -> Identity? {
        try await Task.sleep(for: .milliseconds(200))
        for _ in 0..<floodCount {
            _ = try await handshake.receive("flood")
        }
        return "flooder"
    }
}

@Suite("Handshake")
struct HandshakeTests {

    @Test("Messages queued during the handshake are limited by their size")
    func floodedHandshake() async throws {
        let result = await handshake(client: FloodingMethod(), server: SlowMethod(), serverMaxHeldBytes: smallLimit)
        #expect(result.serverError == .invalidMessage)
        #expect(await !result.serverConnection.isOpen())

        // The same messages fit into the default limit
        let accepted = await handshake(client: FloodingMethod(), server: SlowMethod())
        #expect(try accepted.server.get().remoteIdentity == "flooder")
    }

    @Test("Messages held after the handshake beyond the size limit close the connection")
    func tooManyHeldMessages() async throws {
        let events = EventCollector()
        let (server, client) = MemoryConnection.pair()
        let (serverResult, clientResult) = await connect(
            server: server,
            client: client,
            serverSide: { try await $0.authenticate(using: TokenVerification(token: "secret", identity: "admin"), encoding: BinaryMessageEncoding()) },
            clientSide: { try await $0.authenticate(using: TokenAuthentication(token: "secret"), encoding: BinaryMessageEncoding(), maxHeldBytes: smallLimit, onEvent: events.handler) })
        let authenticated = try serverResult.get()
        let unread = try clientResult.get()
        for index in 0..<floodCount {
            await authenticated.send(message: .value(.integer(index), for: ["a"])).wait()
        }
        await waitForClose(of: client)
        guard case .limitExceeded = events.events.last else {
            Issue.record("Missing event")
            return
        }
        #expect(events.events.count == 1)
        withExtendedLifetime(unread) { }
    }

    @Test("Custom methods")
    func customMethod() async throws {
        let result = await handshake(client: EchoMethod(isInitiator: true), server: EchoMethod(isInitiator: false))
        #expect(try result.server.get().remoteIdentity == "initiator")
        #expect(try result.client.get().remoteIdentity == "responder")
        try await expectConnected(result)
    }

    @Test("Different methods fail")
    func mismatchedMethods() async {
        let result = await handshake(
            client: TokenAuthentication(token: "secret"),
            server: SharedKeyAuthentication(identity: "server", key: SecureRandom.bytes(32), remoteIdentity: "sensor"))
        #expect(result.serverError == .invalidMessage)
        #expect(result.clientError == .invalidMessage)
    }

    @Test("Handshakes time out")
    func timeout() async {
        let result = await handshake(
            client: WaitingMethod(),
            server: TokenVerification(token: "secret", identity: "admin"),
            serverTimeout: .milliseconds(100))
        #expect(result.serverError == .timedOut)
        #expect(result.clientError == .connectionClosed)
    }

    @Test("Messages sent right after the handshake are held until a receiver is set")
    func heldMessages() async throws {
        let (server, client) = MemoryConnection.pair()
        let (serverResult, clientResult) = await connect(
            server: server,
            client: client,
            serverSide: { connection in
                let authenticated = try await connection.authenticate(
                    using: TokenVerification(token: "secret", identity: "admin"), encoding: BinaryMessageEncoding())
                for index in 0..<10 {
                    await authenticated.send(message: .value(.integer(index), for: ["a"])).wait()
                }
                return authenticated
            },
            clientSide: { try await $0.authenticate(using: TokenAuthentication(token: "secret"), encoding: BinaryMessageEncoding()) })
        _ = try serverResult.get()
        let authenticated = try clientResult.get()

        // Give the messages time to arrive before the receiver is set
        try await Task.sleep(for: .milliseconds(50))
        let received = MessageCollector()
        await authenticated.setReceiver(received).wait()
        await received.waitFor(count: 10)
        #expect(await received.values == (0..<10).map { .integer($0) })
    }

    @Test("Messages sent before the remote side starts the handshake are not lost")
    func earlyMessages() async throws {
        let (server, client) = MemoryConnection.pair()
        // The client sends its token before the server starts the handshake
        let clientTask = Task {
            try await client.authenticate(using: TokenAuthentication(token: "secret"), encoding: JsonMessageEncoding())
        }
        try await Task.sleep(for: .milliseconds(50))
        let authenticated = try await server.authenticate(
            using: TokenVerification(token: "secret", identity: "admin"), encoding: JsonMessageEncoding())
        #expect(authenticated.remoteIdentity == "admin")
        _ = try await clientTask.value
    }

    @Test("Handshakes on closed connections fail")
    func closedConnection() async {
        let (server, client) = MemoryConnection.pair()
        client.close()
        await #expect(throws: AuthenticationError.connectionClosed) {
            try await server.authenticate(using: TokenVerification(token: "secret", identity: "admin"), encoding: JsonMessageEncoding())
        }
    }

    @Test("Invalid handshake messages are rejected")
    func invalidMessages() {
        let field = { (value: Value) in SampleTree(value: value) }
        let invalid: [Message] = [
            .request([]),
            .value("accepted", for: []),
            .tree(SampleTree(children: ["type": field("accepted")]), for: ["path"]),
            .tree(SampleTree(children: ["value": field(1)]), for: []),
            .tree(SampleTree(children: ["type": field(1)]), for: []),
            .tree(SampleTree(children: ["type": SampleTree(value: "accepted", children: ["a": field(1)])]), for: []),
            .tree(SampleTree(children: ["type": SampleTree(samples: [Sample(value: "a"), Sample(value: "b")])]), for: []),
            .tree(SampleTree(children: Dictionary(uniqueKeysWithValues: (0...16).map { ("f\($0)", field(1)) })), for: []),
        ]
        for message in invalid {
            #expect(throws: AuthenticationError.invalidMessage) {
                try HandshakeMessage(decoding: message)
            }
        }
    }

    @Test("Handshake messages are encoded as fields")
    func messageFormat() throws {
        let message = HandshakeMessage("hello", ["type": "ignored", "nonce": .data(Data([1, 2]))]).message
        #expect(message.type == .data)
        #expect(message.path.isEmpty)
        #expect(message.data.children["type"]?.currentValue == .string("hello"))
        #expect(message.data.children["nonce"]?.samples.first?.timestamp == nil)

        let decoded = try HandshakeMessage(decoding: message)
        #expect(decoded.type == "hello")
        #expect(try decoded.data("nonce", count: 2) == Data([1, 2]))
        #expect(throws: AuthenticationError.invalidMessage) { try decoded.data("nonce", count: 3) }
        #expect(throws: AuthenticationError.invalidMessage) { try decoded.string("nonce") }
    }
}

// MARK: Custom methods

/// A custom method, where the verifying side sends a challenge, and the other side authenticates it with a shared key
private struct ChallengeAuthentication: AuthenticationMethod {

    let key: HMACKey

    let isVerifying: Bool

    func authenticate(_ handshake: AuthenticationHandshake) async throws -> Identity? {
        guard isVerifying else {
            let nonce = try await handshake.receive("challenge").data("nonce", count: 32)
            let proof = key.sign(handshake.proofData("custom-challenge", .data(nonce)))
            try await handshake.send(HandshakeMessage("proof", ["proof": .data(proof)]))
            return nil
        }
        let nonce = SecureRandom.bytes(32)
        try await handshake.send(HandshakeMessage("challenge", ["nonce": .data(nonce)]))
        let proof = try await handshake.receive("proof").data("proof")
        guard key.verify(proof, for: handshake.proofData("custom-challenge", .data(nonce))) else {
            throw AuthenticationError.invalidCredentials
        }
        return Identity("device", scopes: ["read"], attributes: ["expires": .integer(1_000)])
    }
}

@Suite("Custom methods")
struct CustomMethodTests {

    @Test("Custom proofs are bound to the channel, and identities carry attributes")
    func boundProof() async throws {
        let key = HMACKey(data: SecureRandom.bytes(32))
        let binding = SecureRandom.bytes(32)
        let result = await handshake(
            client: ChallengeAuthentication(key: key, isVerifying: false),
            server: ChallengeAuthentication(key: key, isVerifying: true),
            clientBinding: binding,
            serverBinding: binding)
        let identity = try #require(try result.server.get().remoteIdentity)
        #expect(identity.attributes["expires"] == .integer(1_000))
        #expect(identity == Identity("device", scopes: ["read"], attributes: ["expires": .integer(1_000)]))
        #expect(identity != Identity("device", scopes: ["read"]))

        let mismatch = await handshake(
            client: ChallengeAuthentication(key: key, isVerifying: false),
            server: ChallengeAuthentication(key: key, isVerifying: true),
            clientBinding: binding,
            serverBinding: SecureRandom.bytes(32))
        #expect(mismatch.serverError == .invalidCredentials)
        #expect(mismatch.clientError == .rejected)
    }
}
