import Soil
import SoilSecurity

/**
 A storage that restricts reads, writes, and deletes of a wrapped storage according to an ``AccessControl``, e.g. an ``AccessPolicy``.

 Denied parts of an operation are silently ignored:
 - Writes only store the permitted parts of a tree.
 - Reads only return the permitted parts of a tree, and an empty tree if nothing is permitted.
 - Deletes only remove data from permitted nodes.

 Denied operations are reported as security events.

 To restrict a remote peer, wrap the storage before hosting it over the connection:
 ```swift
 let hosted = await HostedStorage(hosting: storage.authorized(by: policy, for: identity), through: connection)
 ```
 */
public struct AuthorizedStorage: Storage {

    /// The storage containing the data
    public let storage: any Storage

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
     Restrict access to a storage.
     - Parameter storage: The storage to restrict
     - Parameter policy: The rules for access to the storage
     - Parameter identity: The identity of the component restricted by the policy, used for security events
     - Parameter onEvent: A handler for security events, called for each fully or partially denied operation
     */
    public init(wrapping storage: any Storage, policy: any AccessControl, identity: String, onEvent: SecurityEventHandler? = nil) {
        self.storage = storage
        self.filter = .init(policy: policy, identity: identity, onEvent: onEvent)
    }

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
}
