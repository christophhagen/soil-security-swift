import Soil
import SoilSecurity

/**
 Applies an access policy to the operations of a storage.

 Shared implementation of the authorized components.
 */
struct AccessFilter: Sendable {

    let policy: any AccessControl

    /// The identity of the component restricted by the policy, used for security events
    let identity: String

    let onEvent: SecurityEventHandler?

    /// Report a fully or partially denied operation
    private func report(_ operation: AccessOperation, _ path: Path) {
        onEvent?(.accessDenied(identity: identity, operation: operation, path: path))
    }

    /**
     Forward the permitted parts of a tree to a receiver.

     The tree is forwarded synchronously, to preserve the order of writes.
     */
    func write(_ tree: SampleTree, for path: Path, to receiver: any Receiver) -> any Request {
        if policy.permitsAll(.write, at: path, depth: nil) {
            return receiver.accept(tree, for: path)
        }
        var didRemove = false
        guard let pruned = policy.prune(tree, at: path, for: .write, didRemove: &didRemove) else {
            report(.write, path)
            return CompletedRequest()
        }
        if didRemove {
            report(.write, path)
        }
        return receiver.accept(pruned, for: path)
    }

    /**
     Read the permitted parts of a tree from a provider.

     Denied nodes are removed from the result, also for requests without samples (`limitPerNode = 0`).
     If no part is permitted, the provider is not queried, and an empty tree is returned.
     */
    func read(from provider: any Provider, path: Path, from start: Timestamp?, to end: Timestamp?, depth: Int?, limitPerNode: Int?) async -> SampleTree {
        guard policy.mayPermitAny(.read, at: path, depth: depth) else {
            report(.read, path)
            return SampleTree.empty
        }
        let tree = await provider.tree(for: path, from: start, to: end, depth: depth, limitPerNode: limitPerNode)
        if policy.permitsAll(.read, at: path, depth: depth) {
            return tree
        }
        var didRemove = false
        guard let pruned = policy.prune(tree, at: path, for: .read, didRemove: &didRemove) else {
            report(.read, path)
            return SampleTree.empty
        }
        if didRemove {
            report(.read, path)
        }
        return pruned
    }

    /**
     Filter a tree pushed to a subscriber.

     Denials are not reported, since subscriptions may cover any path.
     */
    func filterPush(_ tree: SampleTree, for path: Path) -> (SampleTree)? {
        if policy.permitsAll(.read, at: path, depth: nil) {
            return tree
        }
        return policy.prune(tree, at: path, for: .read)
    }

    /**
     Delete the permitted parts of a region from a storage.

     A fully permitted delete is forwarded unchanged.
     Otherwise the nodes in the region are read from the storage,
     and each permitted node is deleted individually.
     */
    func delete(from storage: any Storage, path: Path, from start: Timestamp?, to end: Timestamp?, depth: Int?, limitPerNode: Int?) -> any Request {
        if policy.permitsAll(.delete, at: path, depth: depth) {
            return storage.delete(path: path, from: start, to: end, depth: depth, limitPerNode: limitPerNode)
        }
        guard policy.mayPermitAny(.delete, at: path, depth: depth) else {
            report(.delete, path)
            return CompletedRequest()
        }
        return AsyncRequest { [self] in
            let structure = await storage.tree(for: path, from: nil, to: nil, depth: depth, limitPerNode: 0)
            let nodes = policy.permittedNodes(.delete, in: structure, at: path)
            guard !nodes.isEmpty else {
                report(.delete, path)
                return
            }
            report(.delete, path)
            for node in nodes {
                await storage.delete(path: node, from: start, to: end, depth: 0, limitPerNode: limitPerNode).wait()
            }
        }
    }
}
