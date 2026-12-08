import Soil
import SoilSecurity

/**
 A receiver that only forwards the parts of trees permitted by the write rules of an ``AccessControl``, e.g. an ``AccessPolicy``.

 Use it for components that only receive data, e.g. the receiver of data from a remote connection.
 */
public struct AuthorizedReceiver: Receiver {

    /// The receiver of the permitted data
    public let receiver: any Receiver

    private let filter: AccessFilter

    /// The policy applied to the received data
    public var policy: any AccessControl {
        filter.policy
    }

    /// The identity of the component restricted by the policy
    public var identity: String {
        filter.identity
    }

    /**
     Restrict the data forwarded to a receiver.
     - Parameter receiver: The receiver of the permitted data
     - Parameter policy: The rules for writing data to the receiver
     - Parameter identity: The identity of the component restricted by the policy, used for security events
     - Parameter onEvent: A handler for security events, called for each fully or partially denied write
     */
    public init(wrapping receiver: any Receiver, policy: any AccessControl, identity: String, onEvent: SecurityEventHandler? = nil) {
        self.receiver = receiver
        self.filter = .init(policy: policy, identity: identity, onEvent: onEvent)
    }

    @discardableResult
    public func accept(_ tree: SampleTree, for path: Path) -> any Request {
        filter.write(tree, for: path, to: receiver)
    }
}
