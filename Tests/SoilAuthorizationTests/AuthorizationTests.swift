import Foundation
import Testing
import Soil
import SoilAuthentication
import SoilAuthorization
import SoilSecurity
import SoilTestSupport

// MARK: Helpers

/// A denied operation reported as a security event
private struct Denial: Equatable {
    let identity: String
    let operation: AccessOperation
    let path: Path

    init(_ operation: AccessOperation, _ path: Path, identity: String = "client") {
        self.identity = identity
        self.operation = operation
        self.path = path
    }
}

/// Collects reported denials
private final class DenialCollector: @unchecked Sendable {

    private let lock = NSLock()

    private var collected: [Denial] = []

    var denials: [Denial] {
        lock.withLock { collected }
    }

    var handler: SecurityEventHandler {
        { event in
            guard case let .accessDenied(identity, operation, path) = event else { return }
            self.lock.withLock { self.collected.append(Denial(operation, path, identity: identity)) }
        }
    }
}

/// Collects trees pushed to a receiver
private final class TreeCollector: Receiver, @unchecked Sendable {

    private let lock = NSLock()

    private var collected: [(path: Path, tree: SampleTree)] = []

    var trees: [(path: Path, tree: SampleTree)] {
        lock.withLock { collected }
    }

    func accept(_ tree: SampleTree, for path: Path) -> any Request {
        lock.withLock { collected.append((path, tree)) }
        return CompletedRequest()
    }
}

private func value(_ number: Int, children: [PathComponent : SampleTree] = [:]) -> SampleTree {
    SampleTree(value: .integer(number), children: children)
}

/// A tree with the structure `/a=1`, `/b=2`, `/b/c=3`, `/d=4`
private func sampleTree() -> SampleTree {
    SampleTree(children: [
        "a": value(1),
        "b": value(2, children: ["c": value(3)]),
        "d": value(4),
    ])
}

private func filledStorage() async -> InMemoryStorage {
    let storage = InMemoryStorage()
    await storage.accept(sampleTree(), for: []).wait()
    return storage
}

/// Repeat a check until it succeeds or the timeout is reached
private func eventually(timeout: TimeInterval = 2, _ check: () async -> Bool) async -> Bool {
    let end = Date().addingTimeInterval(timeout)
    while Date() < end {
        if await check() {
            return true
        }
        try? await Task.sleep(for: .milliseconds(10))
    }
    return await check()
}

// MARK: Rule semantics

@Suite("Access rules")
struct AccessRuleTests {

    @Test("Everything is denied by default")
    func denyByDefault() {
        let policy = AccessPolicy()
        #expect(!policy.isPermitted(.read, at: []))
        #expect(!policy.isPermitted(.write, at: ["a", "b"]))
        #expect(!policy.isPermitted(.delete, at: ["a"]))
    }

    @Test("An allow rule without depth covers the full sub-tree")
    func subtreeAllow() {
        var policy = AccessPolicy()
        policy.allow(.read, at: ["a"])
        #expect(policy.isPermitted(.read, at: ["a"]))
        #expect(policy.isPermitted(.read, at: ["a", "b", "c"]))
        #expect(!policy.isPermitted(.read, at: []))
        #expect(!policy.isPermitted(.read, at: ["b"]))
    }

    @Test("Rights are independent")
    func independentRights() {
        var policy = AccessPolicy()
        policy.allow(.write, at: ["a"])
        #expect(policy.isPermitted(.write, at: ["a"]))
        #expect(!policy.isPermitted(.read, at: ["a"]))
        #expect(!policy.isPermitted(.delete, at: ["a"]))
    }

    @Test("Deeper rules override parent rules")
    func nestedRules() {
        var policy = AccessPolicy()
        policy.allow(.read, at: ["a"])
        policy.deny(.read, at: ["a", "secret"])
        policy.allow(.read, at: ["a", "secret", "public"])
        #expect(policy.isPermitted(.read, at: ["a", "other"]))
        #expect(!policy.isPermitted(.read, at: ["a", "secret"]))
        #expect(!policy.isPermitted(.read, at: ["a", "secret", "x"]))
        #expect(policy.isPermitted(.read, at: ["a", "secret", "public", "x"]))
    }

    @Test("Depth limits the levels covered by a rule")
    func depthLimits() {
        var policy = AccessPolicy()
        policy.allow(.read, at: ["a"], depth: 1)
        #expect(policy.isPermitted(.read, at: ["a"]))
        #expect(policy.isPermitted(.read, at: ["a", "b"]))
        #expect(!policy.isPermitted(.read, at: ["a", "b", "c"]))

        policy.allow(.write, at: ["a"], depth: -3)
        #expect(policy.isPermitted(.write, at: ["a"]))
        #expect(!policy.isPermitted(.write, at: ["a", "b"]))
    }

    @Test("The smaller depth takes precedence at the same path")
    func smallerDepthWins() {
        var policy = AccessPolicy()
        policy.allow(.read, at: ["a"])
        policy.deny(.read, at: ["a"], depth: 1)
        #expect(!policy.isPermitted(.read, at: ["a"]))
        #expect(!policy.isPermitted(.read, at: ["a", "b"]))
        #expect(policy.isPermitted(.read, at: ["a", "b", "c"]))
    }

    @Test("A rule replaces the opposite rule with the same depth")
    func replaceRule() {
        var policy = AccessPolicy()
        policy.allow(.read, at: ["a"])
        policy.deny(.read, at: ["a"])
        #expect(!policy.isPermitted(.read, at: ["a"]))
        policy.allow(.read, at: ["a"])
        #expect(policy.isPermitted(.read, at: ["a"]))
    }

    @Test("Allow all and deny all")
    func predefinedPolicies() {
        #expect(AccessPolicy.allowAll.isPermitted(.delete, at: ["x", "y"]))
        #expect(!AccessPolicy.denyAll.isPermitted(.read, at: []))
    }

    @Test("Pruning keeps the structure leading to permitted nodes")
    func pruneStructure() throws {
        var policy = AccessPolicy()
        policy.allow(.read, at: ["a"])
        policy.allow(.read, at: ["b", "c"])
        let pruned = try #require(policy.prune(sampleTree(), at: [], for: .read))
        #expect(Set(pruned.children.keys) == ["a", "b"])
        #expect(pruned.children["a"]?.currentValue == .integer(1))
        #expect(pruned.children["b"]?.samples.isEmpty == true)
        #expect(pruned.children["b"]?.children["c"]?.currentValue == .integer(3))
        #expect(policy.prune(sampleTree(), at: ["d"], for: .read) == nil)
    }
}

// MARK: Authorized storage

@Suite("Authorized storage")
struct AuthorizedStorageTests {

    @Test("Writes only store permitted data")
    func partialWrite() async {
        let storage = InMemoryStorage()
        let denials = DenialCollector()
        var policy = AccessPolicy()
        policy.allow(.write, at: ["a"])
        policy.allow(.write, at: ["b", "c"])
        let authorized = storage.authorized(by: policy, for: "client", onEvent: denials.handler)

        await authorized.accept(sampleTree(), for: []).wait()

        #expect(await storage.currentValue(for: ["a"]) == .integer(1))
        #expect(await storage.currentValue(for: ["b"]) == nil)
        #expect(await storage.currentValue(for: ["b", "c"]) == .integer(3))
        #expect(await storage.currentValue(for: ["d"]) == nil)
        #expect(denials.denials == [.init(.write, [])])
    }

    @Test("Denied writes store nothing")
    func deniedWrite() async {
        let storage = InMemoryStorage()
        let denials = DenialCollector()
        var policy = AccessPolicy()
        policy.allow(.read, at: [])
        let authorized = storage.authorized(by: policy, for: "client", onEvent: denials.handler)

        await authorized.accept(.integer(5), for: ["a"]).wait()

        #expect(await storage.currentValue(for: ["a"]) == nil)
        #expect(denials.denials == [.init(.write, ["a"])])
    }

    @Test("Reads only return permitted data")
    func partialRead() async {
        let storage = await filledStorage()
        let denials = DenialCollector()
        var policy = AccessPolicy()
        policy.allow(.read, at: ["a"])
        policy.allow(.read, at: ["b", "c"])
        let authorized = storage.authorized(by: policy, for: "client", onEvent: denials.handler)

        let tree = await authorized.currentTree(for: [])

        #expect(Set(tree.children.keys) == ["a", "b"])
        #expect(tree.children["a"]?.currentValue == .integer(1))
        #expect(tree.children["b"]?.samples.isEmpty == true)
        #expect(tree.children["b"]?.children["c"]?.currentValue == .integer(3))
        #expect(denials.denials == [.init(.read, [])])
    }

    @Test("Reads without samples hide denied nodes")
    func structureRead() async {
        let storage = await filledStorage()
        var policy = AccessPolicy()
        policy.allow(.read, at: ["a"])
        let authorized = storage.authorized(by: policy, for: "client")

        let tree = await authorized.tree(for: [], from: nil, to: nil, depth: nil, limitPerNode: 0)

        #expect(Set(tree.children.keys) == ["a"])
    }

    @Test("Fully permitted reads return the original data")
    func permittedRead() async {
        let storage = await filledStorage()
        var policy = AccessPolicy()
        policy.allow(.read, at: ["b"])
        let authorized = storage.authorized(by: policy, for: "client")

        let tree = await authorized.currentTree(for: ["b"])

        #expect(tree.isEqual(to: await storage.currentTree(for: ["b"])))
    }

    @Test("Denied reads return an empty tree")
    func deniedRead() async {
        let storage = await filledStorage()
        let denials = DenialCollector()
        var policy = AccessPolicy()
        policy.allow(.read, at: ["a"])
        let authorized = storage.authorized(by: policy, for: "client", onEvent: denials.handler)

        let tree = await authorized.currentTree(for: ["b"])

        #expect(tree.isEmpty)
        #expect(tree.children.isEmpty)
        #expect(denials.denials == [.init(.read, ["b"])])
    }

    @Test("Permitted deletes are forwarded")
    func permittedDelete() async {
        let storage = await filledStorage()
        var policy = AccessPolicy()
        policy.allow(.delete, at: ["b"])
        let authorized = storage.authorized(by: policy, for: "client")

        await authorized.delete(path: ["b"], from: nil, to: nil, depth: nil).wait()

        #expect(await storage.currentValue(for: ["b"]) == nil)
        #expect(await storage.currentValue(for: ["b", "c"]) == nil)
        #expect(await storage.currentValue(for: ["a"]) == .integer(1))
    }

    @Test("Partial deletes only remove permitted nodes")
    func partialDelete() async {
        let storage = await filledStorage()
        let denials = DenialCollector()
        var policy = AccessPolicy()
        policy.allow(.delete, at: [])
        policy.deny(.delete, at: ["b"], depth: 0)
        let authorized = storage.authorized(by: policy, for: "client", onEvent: denials.handler)

        await authorized.delete(path: [], from: nil, to: nil, depth: nil).wait()

        #expect(await storage.currentValue(for: ["a"]) == nil)
        #expect(await storage.currentValue(for: ["b"]) == .integer(2))
        #expect(await storage.currentValue(for: ["b", "c"]) == nil)
        #expect(await storage.currentValue(for: ["d"]) == nil)
        #expect(denials.denials == [.init(.delete, [])])
    }

    @Test("Denied deletes remove nothing")
    func deniedDelete() async {
        let storage = await filledStorage()
        let denials = DenialCollector()
        var policy = AccessPolicy()
        policy.allow(.read, at: [])
        let authorized = storage.authorized(by: policy, for: "client", onEvent: denials.handler)

        await authorized.delete(path: [], from: nil, to: nil, depth: nil).wait()

        #expect(await storage.currentValue(for: ["a"]) == .integer(1))
        #expect(await storage.currentValue(for: ["b", "c"]) == .integer(3))
        #expect(await storage.currentValue(for: ["d"]) == .integer(4))
        #expect(denials.denials == [.init(.delete, [])])
    }

    @Test("Receivers only get permitted writes")
    func authorizedReceiver() async {
        let collector = TreeCollector()
        var policy = AccessPolicy()
        policy.allow(.write, at: ["a"])
        let receiver = collector.authorized(by: policy, for: "client")

        await receiver.accept(sampleTree(), for: []).wait()
        await receiver.accept(.integer(1), for: ["d"]).wait()

        #expect(collector.trees.count == 1)
        #expect(collector.trees.first.map { Set($0.tree.children.keys) } == ["a"])
    }
}

// MARK: Subscriptions

@Suite("Authorized subscriptions")
struct AuthorizedSubscriptionTests {

    @Test("Subscribers only receive permitted data")
    func filteredPushes() async {
        let observable = ObservingStorage(wrapping: InMemoryStorage())
        var policy = AccessPolicy()
        policy.allow(.read, at: ["a"])
        let authorized = observable.authorized(by: policy, for: "client")
        let collector = TreeCollector()
        await authorized.setReceiver(collector).wait()
        await authorized.include([], depth: nil).wait()

        // Write directly to the storage, bypassing the write rules
        await observable.accept(sampleTree(), for: []).wait()
        await observable.accept(.integer(5), for: ["d"]).wait()

        #expect(collector.trees.count == 1)
        #expect(collector.trees.first.map { Set($0.tree.children.keys) } == ["a"])
        #expect((await authorized.getReceiver() as? TreeCollector) === collector)
    }
}

// MARK: Remote access

@Suite("Authorized remote access")
struct AuthorizedRemoteTests {

    @Test("Remote peers are restricted by the policy")
    func remoteAccess() async throws {
        let storage = await filledStorage()
        var policy = AccessPolicy()
        policy.allow(.read, at: ["a"])
        policy.allow(.all, at: ["b"])

        let (serverSide, clientSide) = MemoryConnection.pair()
        let serverConnection = await serverSide.apply(encoding: BinaryMessageEncoding())
        let clientConnection = await clientSide.apply(encoding: BinaryMessageEncoding())
        let hosted = await HostedObservableStorage(
            host: ObservingStorage(wrapping: storage).authorized(by: policy, for: "client"),
            through: serverConnection)
        let remote = await RemoteStorage(connection: clientConnection, requestTimeout: 2)

        // Reads are filtered
        let tree = await remote.currentTree(for: [])
        #expect(Set(tree.children.keys) == ["a", "b"])
        #expect(tree.children["b"]?.children["c"]?.currentValue == .integer(3))

        // Denied reads are answered immediately with empty data
        let start = Date()
        let denied = await remote.currentTree(for: ["d"])
        #expect(denied.isEmpty)
        #expect(Date().timeIntervalSince(start) < 1)

        // Denied writes and deletes have no effect, permitted ones do
        await remote.accept(.integer(10), for: ["a"]).wait()
        await remote.accept(.integer(20), for: ["b"]).wait()
        await remote.delete(path: ["d"], from: nil, to: nil, depth: nil).wait()
        await remote.delete(path: ["b", "c"], from: nil, to: nil, depth: nil).wait()

        #expect(await eventually {
            let b = await storage.currentValue(for: ["b"])
            let c = await storage.currentValue(for: ["b", "c"])
            return b == .integer(20) && c == nil
        })
        #expect(await storage.currentValue(for: ["a"]) == .integer(1))
        #expect(await storage.currentValue(for: ["d"]) == .integer(4))
        _ = hosted
    }
}

// MARK: Custom access control

/// Permits operations on the paths starting with a prefix, without the optimized checks of a policy
private struct PrefixControl: AccessControl {

    let prefix: Path

    let operations: Set<AccessOperation>

    func isPermitted(_ operation: AccessOperation, at path: Path) -> Bool {
        operations.contains(operation) && path.starts(with: prefix)
    }
}

@Suite("Custom access control")
struct CustomAccessControlTests {

    @Test("Default pruning matches the pruning of a policy")
    func pruning() {
        let control = PrefixControl(prefix: ["b"], operations: [.read])
        var policy = AccessPolicy()
        policy.allow(.read, at: ["b"])

        var didRemove = false
        let pruned = control.prune(sampleTree(), at: [], for: .read, didRemove: &didRemove)
        #expect(didRemove)
        #expect(pruned.map { Set($0.children.keys) } == ["b"])
        #expect(pruned?.children["b"]?.children["c"]?.currentValue == .integer(3))
        #expect(pruned?.isEqual(to: policy.prune(sampleTree(), at: [], for: .read)!) == true)
        #expect(control.prune(sampleTree(), at: [], for: .write) == nil)

        // Permitted nodes are kept without samples, like with policies
        let structure = SampleTree(children: ["b": SampleTree()])
        #expect(control.prune(structure, at: [], for: .read)?.children["b"] != nil)
        #expect(control.permittedNodes(.read, in: sampleTree(), at: []).sorted { $0.count < $1.count } == [["b"], ["b", "c"]])
    }

    @Test("Custom controls restrict storages")
    func storage() async {
        let storage = await filledStorage()
        let denials = DenialCollector()
        let authorized = storage.authorized(by: PrefixControl(prefix: ["b"], operations: [.read, .delete]), for: "client", onEvent: denials.handler)

        let tree = await authorized.currentTree(for: [])
        #expect(Set(tree.children.keys) == ["b"])
        #expect(await authorized.currentTree(for: ["a"]).isEmpty)

        await authorized.delete(path: [], from: nil, to: nil, depth: nil).wait()
        #expect(await storage.currentValue(for: ["a"]) == .integer(1))
        #expect(await storage.currentValue(for: ["b"]) == nil)
        #expect(await storage.currentValue(for: ["b", "c"]) == nil)
        #expect(denials.denials.contains(Denial(.read, [])))
        #expect(denials.denials.contains(Denial(.delete, [])))
    }

    @Test("Dynamic access control changes the rules of existing wrappers")
    func dynamic() async {
        let storage = await filledStorage()
        let control = DynamicAccessControl(.allowAll)
        let authorized = storage.authorized(by: control, for: "client")
        #expect(await authorized.currentValue(for: ["a"]) == .integer(1))

        control.update(.denyAll)
        #expect(await authorized.currentValue(for: ["a"]) == nil)
        await authorized.accept(.integer(10), for: ["a"]).wait()
        #expect(await storage.currentValue(for: ["a"]) == .integer(1))

        var policy = AccessPolicy()
        policy.allow(.write, at: ["a"])
        control.update(policy)
        await authorized.accept(.integer(10), for: ["a"]).wait()
        #expect(await storage.currentValue(for: ["a"]) == .integer(10))
    }

    @Test("Subscribers only receive data permitted by the current rules")
    func dynamicPush() async {
        let control = DynamicAccessControl(.allowAll)
        let authorized = ObservingStorage(wrapping: InMemoryStorage()).authorized(by: control, for: "client")
        let collector = TreeCollector()
        await authorized.setReceiver(collector).wait()
        await authorized.include([], depth: nil).wait()

        await authorized.storage.accept(.integer(1), for: ["a"]).wait()
        control.update(.denyAll)
        await authorized.storage.accept(.integer(2), for: ["a"]).wait()

        #expect(await eventually { collector.trees.count >= 1 })
        try? await Task.sleep(for: .milliseconds(50))
        #expect(collector.trees.map(\.tree.currentValue) == [.integer(1)])
    }
}

@Suite("Hosting over authenticated connections")
struct AuthenticatedHostingTests {

    @Test("The policy restricts the authenticated remote side")
    func host() async throws {
        let storage = await filledStorage()
        let denials = DenialCollector()
        let (serverSide, clientSide) = MemoryConnection.pair()
        let (server, client) = await connect(
            server: serverSide,
            client: clientSide,
            serverSide: { try await $0.authenticate(using: TokenVerification(token: "secret", identity: "client"), encoding: BinaryMessageEncoding()) },
            clientSide: { try await $0.authenticate(using: TokenAuthentication(token: "secret"), encoding: BinaryMessageEncoding()) })
        let messages = try server.get()

        var policy = AccessPolicy()
        policy.allow(.read, at: ["a"])
        let hosted = await messages.host(ObservingStorage(wrapping: storage), policy: policy, onEvent: denials.handler)
        let remote = await RemoteStorage(connection: try client.get(), requestTimeout: 2)

        let tree = await remote.currentTree(for: [])
        #expect(Set(tree.children.keys) == ["a"])
        #expect(denials.denials.contains(Denial(.read, [], identity: "client")))
        _ = hosted
    }
}
