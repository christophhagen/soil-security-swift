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
    public func authorized(by policy: any AccessControl, for identity: String, onEvent: SecurityEventHandler? = nil) -> AuthorizedReceiver {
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
    public func authorized(by policy: any AccessControl, for identity: String, onEvent: SecurityEventHandler? = nil) -> AuthorizedStorage {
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
    public func authorized(by policy: any AccessControl, for identity: String, onEvent: SecurityEventHandler? = nil) -> AuthorizedObservableStorage {
        AuthorizedObservableStorage(wrapping: self, policy: policy, identity: identity, onEvent: onEvent)
    }
}

extension AuthenticatedConnection {

    /**
     Host a storage over the connection, restricted by an access control for the remote identity.

     The storage should only be used by this connection, e.g. a client of a `SharedObservingStorage`.
     The returned hosted storage must be retained for as long as the connection is used.
     - Parameter storage: The storage to host
     - Parameter policy: The rules for access of the remote side, e.g. selected by its ``AuthenticatedConnection/remoteIdentity``.
       Use a ``DynamicAccessControl`` to change the rules while the connection is used.
     - Parameter onEvent: A handler for security events, called for each fully or partially denied operation
     - Returns: The hosted storage
     */
    public func host(_ storage: any ObservableStorage, policy: any AccessControl, onEvent: SecurityEventHandler? = nil) async -> HostedObservableStorage {
        let authorized = storage.authorized(by: policy, for: remoteIdentity?.name ?? "", onEvent: onEvent)
        return await HostedObservableStorage(host: authorized, through: self)
    }

    /**
     Host a storage over the connection, restricted by an access control for the remote identity.

     The returned hosted storage must be retained for as long as the connection is used.
     - Parameter storage: The storage to host
     - Parameter policy: The rules for access of the remote side, e.g. selected by its ``AuthenticatedConnection/remoteIdentity``.
       Use a ``DynamicAccessControl`` to change the rules while the connection is used.
     - Parameter onEvent: A handler for security events, called for each fully or partially denied operation
     - Returns: The hosted storage
     */
    public func host(_ storage: any Storage, policy: any AccessControl, onEvent: SecurityEventHandler? = nil) async -> HostedStorage {
        let authorized = storage.authorized(by: policy, for: remoteIdentity?.name ?? "", onEvent: onEvent)
        return await HostedStorage(hosting: authorized, through: self)
    }
}
