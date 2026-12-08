import Soil
import SoilSecurity

/**
 Decides which operations a component may perform on which paths.

 The authorized components (e.g. ``AuthorizedStorage``) apply an access control to all operations.
 ``AccessPolicy`` provides rules based on paths, and custom types can implement other models,
 e.g. rules depending on the time or on attributes of the identity.

 Only ``isPermitted(_:at:)`` is required. The other functions have default implementations based on it,
 which custom types can replace with more efficient ones.
 The functions may be called concurrently, and should return quickly, since they are called for each operation.
 */
public protocol AccessControl: Sendable {

    /**
     Check if an operation on a single node is permitted.
     - Parameter operation: The operation to check
     - Parameter path: The path of the node
     - Returns: `true`, if the operation is permitted for the node
     */
    func isPermitted(_ operation: AccessOperation, at path: Path) -> Bool

    /**
     Remove all parts of a tree for which an operation is not permitted.

     Samples must only be kept for permitted nodes.
     Nodes without permission are kept without samples, if they lead to permitted nodes.
     Permitted nodes are kept, also without samples.
     - Parameter tree: The tree to filter
     - Parameter path: The path of the tree root
     - Parameter operation: The operation required for the nodes
     - Parameter didRemove: Set to `true`, if any samples or nodes were removed
     - Returns: The filtered tree, or `nil`, if no part of the tree is permitted
     */
    func prune(_ tree: SampleTree, at path: Path, for operation: AccessOperation, didRemove: inout Bool) -> SampleTree?

    /**
     Check if an operation is permitted for every node in a region.

     The check may be conservative: Returning `false` for a fully permitted region only means that the region is checked node by node.
     - Parameter operation: The operation to check
     - Parameter path: The root of the region
     - Parameter depth: The number of levels below the path (`nil` for the full sub-tree)
     */
    func permitsAll(_ operation: AccessOperation, at path: Path, depth: Int?) -> Bool

    /**
     Check if an operation may be permitted for any node in a region.

     The check may be conservative: Returning `true` for a region without permitted nodes only means that the region is checked node by node.
     - Parameter operation: The operation to check
     - Parameter path: The root of the region
     - Parameter depth: The number of levels below the path (`nil` for the full sub-tree)
     */
    func mayPermitAny(_ operation: AccessOperation, at path: Path, depth: Int?) -> Bool

    /**
     Get the paths of all nodes of a tree for which an operation is permitted, regardless of their samples.
     - Parameter operation: The operation to check
     - Parameter tree: The tree containing the nodes to check
     - Parameter path: The path of the tree root
     */
    func permittedNodes(_ operation: AccessOperation, in tree: SampleTree, at path: Path) -> [Path]
}

extension AccessControl {

    public func prune(_ tree: SampleTree, at path: Path, for operation: AccessOperation, didRemove: inout Bool) -> SampleTree? {
        var children: [PathComponent : SampleTree] = [:]
        for (component, child) in tree.children {
            if let pruned = prune(child, at: path + [component], for: operation, didRemove: &didRemove) {
                children[component] = pruned
            } else {
                didRemove = true
            }
        }
        let isPermitted = isPermitted(operation, at: path)
        if !isPermitted, !tree.samples.isEmpty {
            didRemove = true
        }
        guard isPermitted || !children.isEmpty else {
            return nil
        }
        return SampleTree(samples: isPermitted ? tree.samples : [], children: children)
    }

    /// Conservative default, which checks each node
    public func permitsAll(_ operation: AccessOperation, at path: Path, depth: Int?) -> Bool {
        false
    }

    /// Conservative default, which checks each node
    public func mayPermitAny(_ operation: AccessOperation, at path: Path, depth: Int?) -> Bool {
        true
    }

    public func permittedNodes(_ operation: AccessOperation, in tree: SampleTree, at path: Path) -> [Path] {
        var result: [Path] = isPermitted(operation, at: path) ? [path] : []
        for (component, child) in tree.children {
            result += permittedNodes(operation, in: child, at: path + [component])
        }
        return result
    }

    /**
     Remove all parts of a tree for which an operation is not permitted.

     Samples are only kept for permitted nodes.
     Nodes without permission are kept without samples, if they lead to permitted nodes.
     - Parameter tree: The tree to filter
     - Parameter path: The path of the tree root
     - Parameter operation: The operation required for the nodes
     - Returns: The filtered tree, or `nil`, if no part of the tree is permitted
     */
    public func prune(_ tree: SampleTree, at path: Path, for operation: AccessOperation) -> SampleTree? {
        var didRemove = false
        return prune(tree, at: path, for: operation, didRemove: &didRemove)
    }
}
