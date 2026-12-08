import Soil

/**
 The identity of an authenticated component, determined during the handshake.

 The identity is used to select access policies, and to attribute security events.
 */
public struct Identity: Sendable {

    /// The name of the component, e.g. a user name, device id or server name
    public let name: String

    /// Additional permissions granted to the component, e.g. by the token it presented
    public let scopes: Set<String>

    /**
     Additional information about the component, determined by the authentication method.

     Custom methods can pass information to the access policies and the application,
     e.g. the expiry date of a token, the groups of a user, or the issuer of a certificate.
     */
    public let attributes: [String: Value]

    /**
     Create an identity.
     - Parameter name: The name of the component
     - Parameter scopes: Additional permissions granted to the component
     - Parameter attributes: Additional information about the component
     */
    public init(_ name: String, scopes: Set<String> = [], attributes: [String: Value] = [:]) {
        self.name = name
        self.scopes = scopes
        self.attributes = attributes
    }
}

extension Identity: Hashable {

    public func hash(into hasher: inout Hasher) {
        // Values are not hashable, so the attributes are only compared for equality
        hasher.combine(name)
        hasher.combine(scopes)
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
