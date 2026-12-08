import Foundation
import Soil

/**
 An event which is relevant for the security of a system, e.g. for audit logs or monitoring.

 Events never contain secrets, such as tokens, keys or proofs.
 */
public enum SecurityEvent: Sendable {

    /// A client was authenticated
    case authenticated(identity: String)

    /// The authentication of a client failed
    case authenticationFailed(reason: any Error)

    /// The handshake of an encrypted connection failed
    case encryptionFailed(reason: any Error)

    /// A message was (partially) denied by an access policy
    case accessDenied(identity: String, operation: AccessOperation, path: Path)

    /// A limit was exceeded, e.g. the size or rate of messages
    case limitExceeded(identity: String?, limit: String)

    /// The remote side violated a protocol, e.g. by sending a modified encrypted frame
    case protocolViolation(reason: String)

    /**
     An event of a custom component, e.g. a custom authentication method or rate limit.
     - Parameter name: A short name identifying the kind of event, e.g. `"tokenExpired"`
     - Parameter identity: The identity of the component causing the event, if known
     - Parameter details: A description of the event, which must not contain secrets
     - Parameter logLevel: The log level of the event
     */
    case custom(name: String, identity: String?, details: String, logLevel: LogLevel = .warning)
}

/// Receives security events
public typealias SecurityEventHandler = @Sendable (SecurityEvent) -> Void

extension SecurityEvent: CustomStringConvertible {

    public var description: String {
        switch self {
        case .authenticated(let identity):
            "Authenticated '\(identity)'"
        case .authenticationFailed(let reason):
            "Authentication failed: \(reason)"
        case .encryptionFailed(let reason):
            "Encryption failed: \(reason)"
        case .accessDenied(let identity, let operation, let path):
            "Denied \(operation.rawValue) of \(path) for '\(identity)'"
        case .limitExceeded(let identity, let limit):
            "Limit exceeded" + (identity.map { " by '\($0)'" } ?? "") + ": \(limit)"
        case .protocolViolation(let reason):
            "Protocol violation: \(reason)"
        case .custom(let name, let identity, let details, _):
            name + (identity.map { " by '\($0)'" } ?? "") + ": \(details)"
        }
    }

    /// The log level of the event
    public var logLevel: LogLevel {
        switch self {
        case .authenticated: .info
        case .authenticationFailed, .encryptionFailed, .accessDenied, .limitExceeded: .warning
        case .protocolViolation: .error
        case .custom(_, _, _, let logLevel): logLevel
        }
    }
}

extension Logger {

    /**
     Log a security event with its log level.

     Pass the function as the event handler of security components, e.g. `onEvent: logger.log(securityEvent:)`
     */
    public func log(securityEvent event: SecurityEvent) {
        log(event.logLevel, event.description)
    }
}
