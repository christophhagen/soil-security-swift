/**
 The reason why an authentication handshake failed.
 */
public enum AuthenticationError: String, Error, Sendable, CaseIterable {

    /// The remote side rejected the credentials of this side
    case rejected

    /// The remote side failed to authenticate, e.g. with a wrong key or an unknown identity
    case invalidCredentials

    /// Too many authentication attempts were made, see ``RateLimitedAuthentication``
    case rateLimited

    /// The handshake did not complete in time
    case timedOut

    /// The connection was closed during the handshake
    case connectionClosed

    /// The remote side sent a message which does not fit the handshake, e.g. if it uses a different method
    case invalidMessage

    /// Indicate that the failure may be temporary, so that connecting again later may succeed
    public var isTemporary: Bool {
        switch self {
        case .rateLimited, .timedOut, .connectionClosed, .invalidMessage: true
        case .rejected, .invalidCredentials: false
        }
    }

    /// Indicate that the remote side is notified with a rejection, instead of only closing the connection
    var isReportedToRemote: Bool {
        self == .invalidCredentials || self == .rateLimited
    }
}

extension AuthenticationError: CustomStringConvertible {

    public var description: String {
        switch self {
        case .rejected: "The remote side rejected the credentials"
        case .invalidCredentials: "The remote side failed to authenticate"
        case .rateLimited: "Too many authentication attempts"
        case .timedOut: "The authentication did not complete in time"
        case .connectionClosed: "The connection was closed during the authentication"
        case .invalidMessage: "The remote side sent a message that does not fit the authentication handshake"
        }
    }
}
