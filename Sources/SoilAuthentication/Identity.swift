/**
 The identity of an authenticated component, determined during the handshake.

 The identity is used to select access policies, and to attribute security events.
 */
public struct Identity: Sendable, Hashable {

    /// The name of the component, e.g. a user name, device id or server name
    public let name: String

    /// Additional permissions granted to the component, e.g. by the token it presented
    public let scopes: Set<String>

    /**
     Create an identity.
     - Parameter name: The name of the component
     - Parameter scopes: Additional permissions granted to the component
     */
    public init(_ name: String, scopes: Set<String> = []) {
        self.name = name
        self.scopes = scopes
    }
}

extension Identity: ExpressibleByStringLiteral {

    public init(stringLiteral name: String) {
        self.init(name)
    }
}

extension Identity: CustomStringConvertible {

    public var description: String {
        scopes.isEmpty ? name : "\(name) \(scopes.sorted())"
    }
}
