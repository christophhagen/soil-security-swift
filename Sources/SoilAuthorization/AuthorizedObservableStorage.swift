import Soil
import SoilSecurity

/**
 An observable storage that restricts access to a wrapped storage according to an ``AccessControl``, e.g. an ``AccessPolicy``.

 Reads, writes, and deletes are filtered like in ``AuthorizedStorage``.
 Subscriptions can be made for any path, but data pushed to the receiver is filtered by the read rules,
 so that subscribers only receive data they are permitted to read.

 Each peer should use a separate wrapped storage, e.g. a client of a `SharedObservingStorage`:
 ```swift
 let client = await shared.makeClient()
 let hosted = await HostedObservableStorage(host: client.authorized(by: policy, for: identity), through: connection)
 ```
 */
public struct AuthorizedObservableStorage: ObservableStorage {

    /// The storage containing the data
    public let storage: any ObservableStorage

    private let filter: AccessFilter

    /// The policy applied to the storage
    public var policy: any AccessControl {
        filter.policy
    }

    /// The identity of the component restricted by the policy
    public var identity: String {
        filter.identity
    }

    /**
     Restrict access to an observable storage.
     - Parameter storage: The storage to restrict
     - Parameter policy: The rules for access to the storage
     - Parameter identity: The identity of the component restricted by the policy, used for security events
     - Parameter onEvent: A handler for security events, called for each fully or partially denied operation
     */
    public init(wrapping storage: any ObservableStorage, policy: any AccessControl, identity: String, onEvent: SecurityEventHandler? = nil) {
        self.storage = storage
        self.filter = .init(policy: policy, identity: identity, onEvent: onEvent)
    }

    // MARK: Storage

    @discardableResult
    public func accept(_ tree: SampleTree, for path: Path) -> any Request {
        filter.write(tree, for: path, to: storage)
    }

    public func tree(for path: Path, from start: Timestamp?, to end: Timestamp?, depth: Int?, limitPerNode: Int?) async -> SampleTree {
        await filter.read(from: storage, path: path, from: start, to: end, depth: depth, limitPerNode: limitPerNode)
    }

    @discardableResult
    public func delete(path: Path, from start: Timestamp?, to end: Timestamp?, depth: Int?, limitPerNode: Int?) -> any Request {
        filter.delete(from: storage, path: path, from: start, to: end, depth: depth, limitPerNode: limitPerNode)
    }

    // MARK: Distributor

    @discardableResult
    public func setReceiver(_ receiver: (any Receiver)?) -> any Request {
        storage.setReceiver(receiver.map { PushFilter(receiver: $0, filter: filter) })
    }

    public func getReceiver() async -> (any Receiver)? {
        let receiver = await storage.getReceiver()
        return (receiver as? PushFilter)?.receiver ?? receiver
    }

    // MARK: Observable

    @discardableResult
    public func include(_ path: Path, depth: Int?) -> any Request {
        storage.include(path, depth: depth)
    }

    @discardableResult
    public func exclude(_ path: Path, depth: Int?) -> any Request {
        storage.exclude(path, depth: depth)
    }

    @discardableResult
    public func deleteRules(at path: Path, depth: Int?) -> any Request {
        storage.deleteRules(at: path, depth: depth)
    }

    public func isSubscribed(to path: Path) async -> Bool {
        await storage.isSubscribed(to: path)
    }

    public func reduce(_ tree: SampleTree, at path: Path) async -> (SampleTree)? {
        guard let reduced = await storage.reduce(tree, at: path) else {
            return nil
        }
        return filter.filterPush(reduced, for: path)
    }
}

/**
 Removes data from subscription updates that the subscriber is not permitted to read.
 */
private struct PushFilter: Receiver {

    let receiver: any Receiver

    let filter: AccessFilter

    func accept(_ tree: SampleTree, for path: Path) -> any Request {
        guard let filtered = filter.filterPush(tree, for: path) else {
            return CompletedRequest()
        }
        return receiver.accept(filtered, for: path)
    }
}
