import Soil
import SoilSecurity
import SoilAuthentication

extension Receiver {

    /**
     Restrict the data forwarded to this receiver.
     - Parameter policy: The rules for writing data to the receiver
     - Parameter identity: The identity of the component restricted by the policy, used for security events
     - Parameter onEvent: A handler for security events, called for each fully or partially denied write
     */
    public func authorized(by policy: AccessPolicy, for identity: String, onEvent: SecurityEventHandler? = nil) -> AuthorizedReceiver {
        AuthorizedReceiver(wrapping: self, policy: policy, identity: identity, onEvent: onEvent)
    }
}

extension Storage {

    /**
     Restrict access to this storage.
     - Parameter policy: The rules for access to the storage
     - Parameter identity: The identity of the component restricted by the policy, used for security events
     - Parameter onEvent: A handler for security events, called for each fully or partially denied operation
     */
    public func authorized(by policy: AccessPolicy, for identity: String, onEvent: SecurityEventHandler? = nil) -> AuthorizedStorage {
        AuthorizedStorage(wrapping: self, policy: policy, identity: identity, onEvent: onEvent)
    }
}

extension ObservableStorage {

    /**
     Restrict access to this observable storage.
     - Parameter policy: The rules for access to the storage
     - Parameter identity: The identity of the component restricted by the policy, used for security events
     - Parameter onEvent: A handler for security events, called for each fully or partially denied operation
     */
    public func authorized(by policy: AccessPolicy, for identity: String, onEvent: SecurityEventHandler? = nil) -> AuthorizedObservableStorage {
        AuthorizedObservableStorage(wrapping: self, policy: policy, identity: identity, onEvent: onEvent)
    }
}
