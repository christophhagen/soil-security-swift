import Soil
import SoilSecurity

/**
 A set of rules defining which paths may be read, written, and deleted.

 Rules are specified like subscription rules (using `PathRules`), with a path and a depth:
 ```swift
 var policy = AccessPolicy()
 policy.allow(.read, at: ["sensors"])
 policy.deny(.read, at: ["sensors", "secret"])
 policy.allow(.all, at: ["users", identity])
 policy.allow([.write, .delete], at: ["config"], depth: 0)
 ```
 - A rule applies to the path and all paths up to `depth` levels below it (`nil` covers the full sub-tree).
 - The deepest path with an applicable rule decides, so rules on deeper paths override rules on their parents.
 - For rules on the same path, the rule with the smaller depth takes precedence.
 - Adding a rule replaces the opposite rule with the same path and depth.
 - Everything that is not explicitly allowed is denied.
 */
public struct AccessPolicy: Sendable {

    /// The rules for each operation
    private var rules: [AccessOperation : PathRules] = [:]

    /**
     Create a policy that denies all access.
     */
    public init() { }

    /// A policy that denies all access
    public static var denyAll: AccessPolicy {
        AccessPolicy()
    }

    /// A policy that allows all access
    public static var allowAll: AccessPolicy {
        var policy = AccessPolicy()
        policy.allow(.all, at: [])
        return policy
    }

    // MARK: Rules

    /**
     Allow operations on a path.
     - Parameter operations: The operations to permit
     - Parameter path: The path to grant access to
     - Parameter depth: The number of levels below the path to include (`nil` for the full sub-tree)
     */
    public mutating func allow(_ operations: Set<AccessOperation>, at path: Path, depth: Int? = nil) {
        for operation in operations {
            rules[operation, default: .init()].include(path, depth: depth)
        }
    }

    /**
     Allow an operation on a path.
     - Parameter operation: The operation to permit
     - Parameter path: The path to grant access to
     - Parameter depth: The number of levels below the path to include (`nil` for the full sub-tree)
     */
    public mutating func allow(_ operation: AccessOperation, at path: Path, depth: Int? = nil) {
        allow([operation], at: path, depth: depth)
    }

    /**
     Deny operations on a path.
     - Parameter operations: The operations to deny
     - Parameter path: The path to deny access to
     - Parameter depth: The number of levels below the path to include (`nil` for the full sub-tree)
     */
    public mutating func deny(_ operations: Set<AccessOperation>, at path: Path, depth: Int? = nil) {
        for operation in operations {
            rules[operation, default: .init()].exclude(path, depth: depth)
        }
    }

    /**
     Deny an operation on a path.
     - Parameter operation: The operation to deny
     - Parameter path: The path to deny access to
     - Parameter depth: The number of levels below the path to include (`nil` for the full sub-tree)
     */
    public mutating func deny(_ operation: AccessOperation, at path: Path, depth: Int? = nil) {
        deny([operation], at: path, depth: depth)
    }

    // MARK: Queries

    /**
     Check if an operation on a single path is permitted.
     - Parameter operation: The operation to check
     - Parameter path: The path to check
     - Returns: `true`, if the operation is permitted for the path
     */
    public func isPermitted(_ operation: AccessOperation, at path: Path) -> Bool {
        rules(for: operation).isIncluded(path)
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
    public func prune(_ tree: SampleTree, at path: Path, for operation: AccessOperation) -> (SampleTree)? {
        var didRemove = false
        return prune(tree, at: path, for: operation, didRemove: &didRemove)
    }

    func prune(_ tree: SampleTree, at path: Path, for operation: AccessOperation, didRemove: inout Bool) -> (SampleTree)? {
        rules(for: operation).reduce(tree, at: path, keepingEmptyNodes: true, didRemove: &didRemove)
    }

    /// Check if an operation is permitted for every node in a region (conservative)
    func permitsAll(_ operation: AccessOperation, at path: Path, depth: Int?) -> Bool {
        rules(for: operation).includesAll(at: path, depth: depth)
    }

    /// Check if an operation may be permitted for any node in a region (conservative)
    func mayPermitAny(_ operation: AccessOperation, at path: Path, depth: Int?) -> Bool {
        rules(for: operation).includesAny(at: path, depth: depth)
    }

    /// Get the paths of all nodes of a tree for which an operation is permitted
    func permittedNodes(_ operation: AccessOperation, in tree: SampleTree, at path: Path) -> [Path] {
        rules(for: operation).includedNodes(in: tree, at: path)
    }

    private func rules(for operation: AccessOperation) -> PathRules {
        rules[operation] ?? .init()
    }
}
