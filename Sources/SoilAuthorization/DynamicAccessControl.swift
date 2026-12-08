import Foundation
import Soil
import SoilSecurity

/**
 An access control which can be replaced while it is used, e.g. to change or revoke the permissions of a connected component.

 Pass the same instance to the authorized components, and call ``update(_:)`` to apply a new access control
 to all following operations, also on connections which are already established:
 ```swift
 let control = DynamicAccessControl(policy)
 let hosted = await messages.host(client, policy: control)
 ...
 control.update(.denyAll)   // Revoke all permissions
 ```
 Operations which are already in progress may still use the previous access control.
 */
public final class DynamicAccessControl: AccessControl, @unchecked Sendable {

    private let lock = NSLock()

    private var control: any AccessControl

    /**
     Create a dynamic access control.
     - Parameter control: The initial access control
     */
    public init(_ control: any AccessControl) {
        self.control = control
    }

    /// The access control currently applied
    public var current: any AccessControl {
        lock.withLock { control }
    }

    /**
     Replace the access control for all following operations.
     - Parameter control: The new access control
     */
    public func update(_ control: any AccessControl) {
        lock.withLock { self.control = control }
    }

    public func isPermitted(_ operation: AccessOperation, at path: Path) -> Bool {
        current.isPermitted(operation, at: path)
    }

    public func prune(_ tree: SampleTree, at path: Path, for operation: AccessOperation, didRemove: inout Bool) -> SampleTree? {
        current.prune(tree, at: path, for: operation, didRemove: &didRemove)
    }

    public func permitsAll(_ operation: AccessOperation, at path: Path, depth: Int?) -> Bool {
        current.permitsAll(operation, at: path, depth: depth)
    }

    public func mayPermitAny(_ operation: AccessOperation, at path: Path, depth: Int?) -> Bool {
        current.mayPermitAny(operation, at: path, depth: depth)
    }

    public func permittedNodes(_ operation: AccessOperation, in tree: SampleTree, at path: Path) -> [Path] {
        current.permittedNodes(operation, in: tree, at: path)
    }
}
